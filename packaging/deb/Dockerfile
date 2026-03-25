ARG BASE_IMAGE=ubuntu:22.04
FROM ${BASE_IMAGE}

ARG DISTRO_TAG

ENV DEBIAN_FRONTEND=noninteractive

# Build dependencies: Python for venv, Ruby for fpm
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip \
        ruby ruby-dev gcc make \
    && gem install --no-document fpm \
    && rm -rf /var/lib/apt/lists/*

# Copy source and build wheel inside the container
WORKDIR /src
COPY pyproject.toml LICENSE README.md ./
COPY eip_mcp/ eip_mcp/
COPY packaging/deb/preinst.sh /scripts/preinst.sh
COPY packaging/deb/postrm.sh /scripts/postrm.sh
# Older distro images ship pip versions that do not support the
# `pip --python` bootstrap path used by modern `python -m build`.
RUN python3 -m venv /tmp/buildenv \
    && /tmp/buildenv/bin/python -m pip install --no-cache-dir --upgrade pip build \
    && /tmp/buildenv/bin/python -m build --wheel \
    && rm -rf /tmp/buildenv

# Install into the target venv location
RUN python3 -m venv /opt/eip-mcp \
    && /opt/eip-mcp/bin/pip install --no-cache-dir dist/*.whl

# Strip pip cache and unnecessary files from the venv
RUN find /opt/eip-mcp -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null; \
    rm -rf /opt/eip-mcp/lib/python*/site-packages/pip* \
           /opt/eip-mcp/lib/python*/site-packages/setuptools* \
           /opt/eip-mcp/lib/python*/site-packages/pkg_resources*

# Create the CLI symlink
RUN mkdir -p /usr/local/bin \
    && ln -sf /opt/eip-mcp/bin/eip-mcp /usr/local/bin/eip-mcp

# Build .deb
ARG VERSION
ARG SUITE
RUN test -n "$VERSION" || { echo "ERROR: --build-arg VERSION is required"; exit 1; }
RUN test -n "$DISTRO_TAG" || { echo "ERROR: --build-arg DISTRO_TAG is required"; exit 1; }
RUN test -n "$SUITE" || { echo "ERROR: --build-arg SUITE is required"; exit 1; }

RUN DEB_ARCH=$(dpkg --print-architecture) && mkdir /out && fpm \
    -s dir \
    -t deb \
    -n eip-mcp \
    -v "${VERSION}~${SUITE}" \
    -a "${DEB_ARCH}" \
    --description "MCP server for the Exploit Intelligence Platform — vulnerability and exploit intelligence for AI assistants" \
    --url "https://github.com/exploitintel/eip-mcp" \
    --license "MIT" \
    --maintainer "Exploit Intelligence Platform" \
    --vendor "Exploit Intelligence Platform" \
    --category utils \
    --depends python3 \
    --deb-no-default-config-files \
    --before-install /scripts/preinst.sh \
    --after-remove /scripts/postrm.sh \
    -p "/out/eip-mcp_${VERSION}_${DISTRO_TAG}_${DEB_ARCH}.deb" \
    -C / \
    opt/eip-mcp \
    usr/local/bin/eip-mcp
