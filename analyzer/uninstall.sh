#!/bin/bash
# Turn scanning off. Quarantined mail and results are kept.
set -euo pipefail
postconf -PX "smtp/inet/content_filter"
systemctl restart postfix
systemctl disable --now phishlab-dashboard
echo "Scanning is OFF. Mail is delivered without checks."
