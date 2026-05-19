.PHONY: release tag-release build clean check deb pypi pypi-release upload-repo fmt fmt-check lint check-file-sizes

# ── Code formatting ─────────────────────────────────────────────────────────
#   make fmt        — auto-format eip_mcp/, tests/, scripts/ with ruff
#   make fmt-check  — fail if any file is not formatted (CI-friendly)
#   make lint       — run ruff lint over the project
fmt:
	$(call require,ruff,pip install -e ".[dev]" or pip install ruff)
	@echo "--- Formatting Python sources with ruff"
	ruff format eip_mcp tests scripts

fmt-check:
	$(call require,ruff,pip install -e ".[dev]" or pip install ruff)
	@echo "--- Checking Python formatting with ruff"
	ruff format --check eip_mcp tests scripts

lint:
	$(call require,ruff,pip install -e ".[dev]" or pip install ruff)
	@echo "--- Linting Python sources with ruff"
	ruff check eip_mcp tests scripts

# ── Repository hygiene ──────────────────────────────────────────────────────
#   make check-file-sizes — fail if any tracked file is over the size caps
check-file-sizes:
	@echo "--- Checking tracked file sizes"
	python3 scripts/check_file_sizes.py

# ── Dependency checks ────────────────────────────────────────────────────────
require = $(if $(shell command -v $(1) 2>/dev/null),,$(error "$(1)" not found. $(2)))

# ── Release a new version ────────────────────────────────────────────────────
#   make release VERSION=0.2.0
#
# Legacy local full-release path. This repo is canonically released via
# GitHub Actions (`make tag-release VERSION=X.Y.Z`). Keep this target only
# for emergency/manual use; prefer the GitHub tag-driven path.
# Requires: pip install build twine, Docker, tea CLI

release:
ifndef VERSION
	$(error VERSION is required. Usage: make release VERSION=0.2.0)
endif
	$(call require,python3,Install Python 3)
	$(call require,twine,pip install twine)
	$(call require,docker,Install Docker Desktop or docker-ce)
	$(call require,tea,Install Gitea CLI: https://codeberg.org/gitea/tea)
	@echo ""
	@echo "==> Releasing eip-mcp $(VERSION)"
	@echo ""
	@# Validate version looks like semver (X.Y.Z)
	@echo "$(VERSION)" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$$' || \
		(echo "ERROR: VERSION must be semver (e.g. 0.2.0), got: $(VERSION)" && exit 1)
	@# 1. Bump version in both files
	@echo "--- Bumping version to $(VERSION)"
	python3 scripts/bump_version.py $(VERSION)
	@# 2. Clean
	$(MAKE) clean
	@# 3. Build PyPI wheel+sdist, twine check
	$(MAKE) build
	$(MAKE) check
	@# 4. Build all .debs
	$(MAKE) deb
	@# 5. Upload to PyPI
	$(MAKE) pypi
	@# 6. Git commit, tag, push
	@echo "--- Git commit and tag"
	git add pyproject.toml eip_mcp/__init__.py server.json
	git commit -m "Bump version to $(VERSION)"
	git tag v$(VERSION)
	git push
	git push --tags
	@# 7. Upload to APT repo
	$(MAKE) upload-repo
	@# 8. Codeberg release with .debs attached
	@echo "--- Creating Codeberg release"
	tea release create \
		--tag v$(VERSION) \
		--title "v$(VERSION)" \
		--asset dist/eip-mcp_$(VERSION)_*_all.deb
	@echo ""
	@echo "==> eip-mcp $(VERSION) released!"
	@echo "    https://pypi.org/project/eip-mcp/$(VERSION)/"
	@echo ""

# ── PyPI-only release ───────────────────────────────────────────────────────
#   make pypi-release VERSION=0.2.0
#
# Local PyPI-only path. Bumps version, builds, validates, and uploads to PyPI.
# Does NOT require git push or GitHub release access.

pypi-release:
ifndef VERSION
	$(error VERSION is required. Usage: make pypi-release VERSION=0.2.0)
endif
	$(call require,python3,Install Python 3)
	$(call require,twine,pip install twine)
	@echo ""
	@echo "==> PyPI release eip-mcp $(VERSION)"
	@echo ""
	@echo "$(VERSION)" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$$' || \
		(echo "ERROR: VERSION must be semver (e.g. 0.2.0), got: $(VERSION)" && exit 1)
	@echo "--- Bumping version to $(VERSION)"
	python3 scripts/bump_version.py $(VERSION)
	$(MAKE) clean
	$(MAKE) build
	$(MAKE) check
	$(MAKE) pypi
	@echo ""
	@echo "==> eip-mcp $(VERSION) uploaded to PyPI!"
	@echo "    https://pypi.org/project/eip-mcp/$(VERSION)/"
	@echo ""

# ── Tag a release (CI builds + uploads) ──────────────────────────────────────
#   make tag-release VERSION=0.2.0
#
# Recommended release path. Bumps version, commits, tags, and pushes to GitHub.
# The pushed tag vX.Y.Z triggers .github/workflows/release.yml, which:
# - builds wheel + sdist
# - builds .deb packages across the distro/arch matrix
# - uploads wheel/sdist to PyPI
# - creates a GitHub Release
# - uploads .debs to the APT repo when REPO_* secrets are configured

tag-release:
ifndef VERSION
	$(error VERSION is required. Usage: make tag-release VERSION=0.2.0)
endif
	@echo "$(VERSION)" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$$' || \
		(echo "ERROR: VERSION must be semver (e.g. 0.2.0), got: $(VERSION)" && exit 1)
	@echo ""
	@echo "==> Tagging eip-mcp $(VERSION) (GitHub Actions will build and release)"
	@echo ""
	python3 scripts/bump_version.py $(VERSION)
	git add pyproject.toml eip_mcp/__init__.py server.json
	git commit -m "Bump version to $(VERSION)"
	git tag v$(VERSION)
	git push
	git push --tags
	@echo ""
	@echo "==> Tag v$(VERSION) pushed — GitHub Actions will build and release."
	@echo ""

# ── Build sdist + wheel ───────────────────────────────────────────────────────
build:
	$(call require,python3,Install Python 3)
	@python3 -c "import build" 2>/dev/null || { echo "ERROR: 'build' module not found. Run: pip install build"; exit 1; }
	@echo "--- Building package"
	python3 -m build

# ── Remove build artifacts ────────────────────────────────────────────────────
clean:
	@echo "--- Cleaning build artifacts"
	rm -rf dist/ build/ *.egg-info

# ── Dry-run: build and validate with twine ────────────────────────────────────
check:
	$(call require,twine,pip install twine)
	@echo "--- Checking package"
	twine check dist/*

# ── Upload to PyPI (wheel + sdist only, not .debs) ───────────────────────────
pypi:
	$(call require,twine,pip install twine)
	@echo "--- Uploading to PyPI"
	twine upload dist/*.whl dist/*.tar.gz

# ── Upload .debs to APT repo server ──────────────────────────────────────────
#   make upload-repo       — upload all .debs in dist/ to repo.exploit-intel.com
upload-repo:
	@echo "--- Uploading .debs to APT repo"
	@ls dist/*.deb >/dev/null 2>&1 || { echo "No .deb files in dist/. Run 'make deb' first."; exit 1; }
	scp dist/*.deb root@$${REPO_HOST:?Set REPO_HOST}:/var/www/apt/incoming/
	ssh root@$${REPO_HOST:?Set REPO_HOST} "bash /root/upload-debs.sh"

# ── Build .deb package(s) (requires Docker) ──────────────────────────────────
#   make deb              — build all 4 distros
#   make deb DISTRO=kali  — build one distro
deb:
	$(call require,docker,Install Docker Desktop or docker-ce)
	@echo "--- Building .deb package(s)"
ifdef DISTRO
	packaging/deb/build.sh $(DISTRO)
else
	packaging/deb/build.sh
endif
