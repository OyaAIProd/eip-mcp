#!/bin/sh
set -e

VERSION=$(cat /opt/eip-mcp/.package-version)

python3 -m venv /opt/eip-mcp
/opt/eip-mcp/bin/pip install --no-cache-dir "eip-mcp==${VERSION}"
ln -sf /opt/eip-mcp/bin/eip-mcp /usr/local/bin/eip-mcp

exit 0
