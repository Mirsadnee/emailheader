#!/usr/bin/env bash
set -euo pipefail

echo "Installing Email Header Security Audit Pro dependencies..."
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
chmod +x bin/email-trace.sh tools/email_header_audit.py

echo ""
echo "Optional tools:"
echo "  whois  -> used by --whois"
echo ""
echo "Linux install example:"
echo "  sudo apt install whois"
echo ""
echo "Done. Test with:"
echo "  ./bin/email-trace.sh --all examples/sample_header.txt"
