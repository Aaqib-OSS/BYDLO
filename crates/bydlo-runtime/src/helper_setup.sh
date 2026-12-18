# Copy the helper of an AppImage into a root-owned directory and register it, or undo that
# (ADR-0004). Started by helper_setup.rs as: pkexec /bin/sh -c <this text> bydlo-helper-setup
#   install <SHA-256 of the tar archive on stdin>
#   remove
# Nothing is read or executed from a directory the user controls: the archive arrives on
# stdin and is verified after it has been written to a directory only root can change.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
unit=/etc/systemd/system/bydlo-helper.service

# The exit codes are part of the interface with helper_setup.rs.
unavailable=10
foreign=11
corrupt=12
failed=13

[ -d /run/systemd/system ] && [ ! -e /etc/NIXOS ] || exit $unavailable
mkdir -p /opt 2>/dev/null || exit $unavailable
# /opt is a link to /var/opt on immutable systems. The helper checks the resolved path too.
base=$(readlink -f /opt)
path=$base
while :; do
    [ "$(stat -c %u "$path")" = 0 ] || exit $unavailable
    [ -z "$(find "$path" -maxdepth 0 -perm /022)" ] || exit $unavailable
    [ "$path" != / ] || break
    path=$(dirname "$path")
done
dir=$base/bydlo-helper

ours() { grep -qsF "\"$dir/bydlo-helper\" serve " "$unit"; }
# A helper from a package or another directory belongs to that installation.
if [ -e "$unit" ] && ! ours; then exit $foreign; fi

case "$1" in
    install)
        case "${PKEXEC_UID:-}" in '' | 0 | *[!0-9]*) exit $failed ;; esac
        stage=$(mktemp -d "$base/.bydlo-helper.XXXXXX") || exit $unavailable
        trap 'rm -rf "$stage"' EXIT
        cat > "$stage/payload.tar"
        echo "$2  $stage/payload.tar" | sha256sum -c > /dev/null 2>&1 || exit $corrupt
        mkdir "$stage/new"
        tar -xf "$stage/payload.tar" -C "$stage/new" --no-same-owner || exit $corrupt
        # A default ACL on /opt overrides the umask. Nobody else can enter the stage yet.
        chmod -R u=rwX,go=rX "$stage/new"
        # Stopping the earlier service rolls back its network changes.
        if ours; then "$dir/bydlo-helper" uninstall || exit $failed; fi
        rm -rf "$dir"
        mv "$stage/new" "$dir"
        if command -v restorecon > /dev/null; then restorecon -R "$dir" || :; fi
        if ! "$dir/bydlo-helper" install --owner "$PKEXEC_UID"; then
            "$dir/bydlo-helper" uninstall || :
            rm -rf "$dir"
            exit $failed
        fi
        ;;
    remove)
        if ours; then "$dir/bydlo-helper" uninstall || exit $failed; fi
        # Keep the helper while its journal still has changes to undo: a new installation does it.
        journal=/var/lib/bydlo-helper/rollback.json
        if [ -e "$journal" ] && ! grep -q '"changes":\[\]' "$journal"; then exit $failed; fi
        rm -rf "$dir" /var/lib/bydlo-helper/components
        ;;
    *) exit $failed ;;
esac
