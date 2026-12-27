# Stop and unregister a helper service that runs this package's binary. Stopping it rolls
# back its network changes (ADR-0004).
unit=/etc/systemd/system/bydlo-helper.service
if grep -qsF '"/usr/lib/bydlo/bydlo-helper"' "$unit"; then
    /usr/lib/bydlo/bydlo-helper uninstall || {
        echo "bydlo: could not remove the BYDLO helper service" >&2
        exit 1
    }
fi
