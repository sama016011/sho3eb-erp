#!/bin/bash
# Sho3eb ERP - Linux server installer bootstrap:  wget -qO- https://sama016011.github.io/sho3eb-erp/i | sudo bash
U='https://sama016011.github.io/sho3eb-erp/linux.sh'
F=/tmp/sho3eb-setup.sh
if command -v curl >/dev/null 2>&1; then curl -fsSL "$U?v=$(date +%s)" -o "$F"; else wget -qO "$F" "$U?v=$(date +%s)"; fi || { echo 'Download failed - check the internet connection.'; exit 1; }
exec bash "$F" "$@"
