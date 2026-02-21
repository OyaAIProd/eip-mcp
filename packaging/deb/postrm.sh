#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    rm -rf /opt/eip-mcp
    rm -f /usr/local/bin/eip-mcp
fi

exit 0
