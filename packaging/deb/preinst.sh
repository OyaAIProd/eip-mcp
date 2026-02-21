#!/bin/sh
set -e

if [ "$1" = "upgrade" ] || [ "$1" = "install" ]; then
    rm -rf /opt/eip-mcp
fi

exit 0
