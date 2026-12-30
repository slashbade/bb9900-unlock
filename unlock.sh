#!/usr/bin/env bash
# One-click unlock for a retail BlackBerry Bold 9900 (BBOS 7.1) on Linux.
#
#   ./unlock.sh                 # deploy boot persistence and verify its readback
#   ./unlock.sh --reboot        # reboot only after a matching readback
#
# Requires: python3, pyusb, a libusb backend, and the phone on USB in OS mode
# (PID 0fca:8004). On WSL2, attach the device first with usbipd (see README).
set -euo pipefail
cd "$(dirname "$0")"

if ! python3 -c 'import usb.core' 2>/dev/null; then
    echo "Installing pyusb ..." >&2
    python3 -m pip install --user -r requirements.txt
fi

exec python3 -m bb9900 unlock "$@"
