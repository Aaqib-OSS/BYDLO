# Restart a helper service that runs this package's binary, so that the app and the helper
# stay the same version. A helper installed from another directory is left alone.
unit=/etc/systemd/system/bydlo-helper.service
if [ -d /run/systemd/system ] && grep -qsF '"/usr/lib/bydlo/bydlo-helper"' "$unit"; then
    systemctl try-restart bydlo-helper.service || :
fi
