#!/bin/sh
set -e

# On upgrade, remove the old venv so it's cleanly replaced
if [ "$1" = "upgrade" ] || [ "$1" = "install" ]; then
    rm -rf /opt/eip-mcp
fi

exit 0
