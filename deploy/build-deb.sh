#!/usr/bin/env bash
# Reproducible Debian (.deb) packager for glpi-agent-rs using standard dpkg-deb.
# Usage: deploy/build-deb.sh [binary-path] [deb-arch] [output-dir]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BINARY="${1:-${REPO_ROOT}/target/release/glpi-agent-rs}"
OUT_DIR="${3:-${REPO_ROOT}/dist}"

if [[ ! -x "${BINARY}" ]]; then
    echo "error: release binary not found or not executable: ${BINARY}" >&2
    echo "hint: run 'cargo build --release --locked' first" >&2
    exit 1
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "error: dpkg-deb is required to build .deb packages" >&2
    exit 1
fi

# Extract package version from Cargo.toml (first version = "..." under [package]).
VERSION="${VERSION:-$(awk -F'"' '/^version[[:space:]]*=/{print $2; exit}' "${REPO_ROOT}/Cargo.toml")}"
if [[ -z "${VERSION}" ]]; then
    echo "error: could not determine version from ${REPO_ROOT}/Cargo.toml" >&2
    exit 1
fi

if [[ -n "${2:-}" ]]; then
    ARCH="$2"
elif command -v dpkg >/dev/null 2>&1; then
    ARCH="$(dpkg --print-architecture)"
else
    case "$(uname -m)" in
        x86_64)  ARCH="amd64" ;;
        aarch64) ARCH="arm64" ;;
        *)
            echo "error: unsupported architecture $(uname -m); pass deb-arch explicitly" >&2
            exit 1
            ;;
    esac
fi

# Reproducible timestamps via SOURCE_DATE_EPOCH (defaults to HEAD commit time or 0).
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
    if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        SOURCE_DATE_EPOCH="$(git -C "${REPO_ROOT}" log -1 --format=%ct)"
    else
        SOURCE_DATE_EPOCH=0
    fi
fi
export SOURCE_DATE_EPOCH

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT
chmod 0755 "${STAGE}"

install -d -m 0755 \
    "${STAGE}/DEBIAN" \
    "${STAGE}/usr/bin" \
    "${STAGE}/lib/systemd/system" \
    "${STAGE}/etc/glpi-agent-rs"

# Binary
install -m 0755 "${BINARY}" "${STAGE}/usr/bin/glpi-agent-rs"

# Hardened systemd unit (pointed at /usr/bin/glpi-agent-rs for packaged installs)
sed 's|^ExecStart=/usr/local/bin/glpi-agent-rs|ExecStart=/usr/bin/glpi-agent-rs|' \
    "${REPO_ROOT}/deploy/glpi-agent-rs.service" \
    > "${STAGE}/lib/systemd/system/glpi-agent-rs.service"
chmod 0644 "${STAGE}/lib/systemd/system/glpi-agent-rs.service"

if ! grep -q '^ExecStart=/usr/bin/glpi-agent-rs ' "${STAGE}/lib/systemd/system/glpi-agent-rs.service"; then
    echo "error: staged systemd unit does not point to /usr/bin/glpi-agent-rs" >&2
    exit 1
fi

# Default configuration (0640, declared in DEBIAN/conffiles so upgrades never overwrite user edits)
install -m 0640 "${REPO_ROOT}/deploy/config.example.toml" "${STAGE}/etc/glpi-agent-rs/config.toml"

cat > "${STAGE}/DEBIAN/conffiles" <<'EOF'
/etc/glpi-agent-rs/config.toml
EOF
chmod 0644 "${STAGE}/DEBIAN/conffiles"

INSTALLED_SIZE="$(du -sk --exclude=DEBIAN "${STAGE}" | awk '{print $1}')"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: glpi-agent-rs
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: 0xNath <noreply@github.com>
Homepage: https://github.com/0xNath/glpi-agent-rs
Description: Pure-Rust GLPI agent with real-time WebSocket telemetry
 A pure-Rust (#![forbid(unsafe_code)]) clone of GLPI-Agent providing native
 GLPI JSON inventory, Linux hardware/storage/runtime collectors, proactive
 X.509 certificate and threshold watchdog, incremental inventory drift events,
 HMAC-SHA256 signed CMDB snapshots, and read-only allowlisted remote probes.
EOF
chmod 0644 "${STAGE}/DEBIAN/control"

# Normalize mtimes for reproducible archives.
find "${STAGE}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

mkdir -p "${OUT_DIR}"
DEB_PATH="${OUT_DIR}/glpi-agent-rs_${VERSION}_${ARCH}.deb"

dpkg-deb --build --root-owner-group "${STAGE}" "${DEB_PATH}"
echo "Built ${DEB_PATH}"
