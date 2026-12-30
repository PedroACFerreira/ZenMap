#!/bin/sh
# ZenMap (zmap) universal POSIX /bin/sh installer
# Works on Debian (8/9/10/11/12/13+, dash), Ubuntu, RHEL/CentOS/Alma/Rocky 7+, Fedora, Alpine (BusyBox ash),
# Arch, NixOS, macOS (arm64/x86_64), and FreeBSD/OpenBSD/NetBSD (prebuilt or cargo fallback).
set -eu

REPO_SLUG="${ZMAP_GITHUB_REPO:-PedroACFerreira/ZenMap}"
INSTALL_DIR="${ZMAP_INSTALL_DIR:-${HOME}/.local/bin}"
WIRE_AGENTS=1
WIRE_SHIMS=1
AUTO_UPDATE=1
TELEMETRY=""
UNINSTALL=0
DRY_RUN=0
VERSION="${ZMAP_VERSION:-latest}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --auto|--shims|--with-ctags-shim)
      WIRE_SHIMS=1
      shift
      ;;
    --no-shims|--bin-only)
      WIRE_SHIMS=0
      shift
      ;;
    --no-wire-agents)
      WIRE_AGENTS=0
      WIRE_SHIMS=0
      shift
      ;;
    --no-auto-update)
      AUTO_UPDATE=0
      shift
      ;;
    --telemetry)
      if [ "$#" -lt 2 ]; then
        echo "zmap install: --telemetry requires on or off" >&2
        exit 2
      fi
      TELEMETRY="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --bin-dir|--prefix)
      if [ "$#" -lt 2 ]; then
        echo "zmap install: $1 requires a directory argument" >&2
        exit 2
      fi
      INSTALL_DIR="$2"
      shift 2
      ;;
    --version)
      if [ "$#" -lt 2 ]; then
        echo "zmap install: --version requires a tag (e.g. v0.1.0 or latest)" >&2
        exit 2
      fi
      VERSION="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: install.sh [--bin-dir DIR] [--version TAG] [--no-shims] [--no-wire-agents] [--no-auto-update] [--telemetry on|off] [--uninstall] [--dry-run]"
      exit 0
      ;;
    *)
      echo "Unknown flag: $1" >&2
      exit 2
      ;;
  esac
done

while [ "${INSTALL_DIR}" != "/" ] && [ "${INSTALL_DIR%/}" != "${INSTALL_DIR}" ]; do
  INSTALL_DIR="${INSTALL_DIR%/}"
done

if [ "${UNINSTALL}" -eq 1 ]; then
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] Would uninstall zmap and restore any wrapper backups in ${INSTALL_DIR}"
    exit 0
  fi
  if [ -x "${INSTALL_DIR}/zmap" ]; then
    ZMAP_INSTALL_DIR="${INSTALL_DIR}" "${INSTALL_DIR}/zmap" --unwire-agents >/dev/null 2>&1 || true
  fi
  for shim in zenmap ctags universal-ctags etags readtags ast-grep; do
    target_shim="${INSTALL_DIR}/${shim}"
    backup_shim="${INSTALL_DIR}/${shim}.bak-pre-zmap"
    if [ -L "${target_shim}" ]; then
      rm -f "${target_shim}"
    fi
    if [ -e "${backup_shim}" ] || [ -L "${backup_shim}" ]; then
      mv -f "${backup_shim}" "${target_shim}"
    fi
  done
  rm -f "${INSTALL_DIR}/zmap"
  CFG_DIR="${ZMAP_CONFIG_DIR:-${XDG_CONFIG_HOME:-${HOME}/.config}/zmap}"
  rm -f "${CFG_DIR}/autoupdate"
  rmdir "${CFG_DIR}" 2>/dev/null || true
  echo "Uninstalled zmap from ${INSTALL_DIR}"
  exit 0
fi

finish_install() {
  src_bin="$1"
  mkdir -p "${INSTALL_DIR}"
  cp "${src_bin}" "${INSTALL_DIR}/zmap.tmp.$$"
  chmod 0755 "${INSTALL_DIR}/zmap.tmp.$$"
  mv -f "${INSTALL_DIR}/zmap.tmp.$$" "${INSTALL_DIR}/zmap"
  echo "Installed zmap to ${INSTALL_DIR}/zmap"
  if [ "${AUTO_UPDATE}" -eq 1 ]; then
    "${INSTALL_DIR}/zmap" --auto-update on >/dev/null 2>&1 || true
  else
    "${INSTALL_DIR}/zmap" --auto-update off >/dev/null 2>&1 || true
  fi
  if [ -n "${TELEMETRY}" ]; then
    "${INSTALL_DIR}/zmap" --telemetry "${TELEMETRY}" >/dev/null 2>&1 || true
  fi
  if [ "${WIRE_AGENTS}" -eq 1 ] && [ "${WIRE_SHIMS}" -eq 1 ]; then
    ZMAP_INSTALL_DIR="${INSTALL_DIR}" "${INSTALL_DIR}/zmap" --audit-agents --fix --shims || true
  elif [ "${WIRE_AGENTS}" -eq 1 ]; then
    ZMAP_INSTALL_DIR="${INSTALL_DIR}" "${INSTALL_DIR}/zmap" --audit-agents --fix || true
  elif [ "${WIRE_SHIMS}" -eq 1 ]; then
    ZMAP_INSTALL_DIR="${INSTALL_DIR}" "${INSTALL_DIR}/zmap" --audit-agents --shims || true
  fi
}

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
if [ -x "${SCRIPT_DIR}/zmap" ] && [ "${VERSION}" = "latest" ] && [ -z "${ZMAP_FORCE_DOWNLOAD:-}" ]; then
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] Would install local ${SCRIPT_DIR}/zmap into ${INSTALL_DIR}/zmap"
    exit 0
  fi
  finish_install "${SCRIPT_DIR}/zmap"
  exit 0
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
TARGET=""
case "${OS}" in
  Linux)
    case "${ARCH}" in
      x86_64|amd64)              TARGET="x86_64-unknown-linux-musl" ;;
      aarch64|arm64)             TARGET="aarch64-unknown-linux-musl" ;;
    esac
    ;;
  Darwin)
    if [ "${ARCH}" = "x86_64" ] && [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
      ARCH="arm64"
    fi
    case "${ARCH}" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64|amd64)  TARGET="x86_64-apple-darwin" ;;
    esac
    ;;
esac

if [ "${DRY_RUN}" -eq 1 ]; then
  echo "[dry-run] Would install zmap (${TARGET:-cargo-source}) into ${INSTALL_DIR}/zmap"
  exit 0
fi

mkdir -p "${INSTALL_DIR}"
WORK_BASE="${TMPDIR:-${HOME}/.cache/scratch}"
mkdir -p "${WORK_BASE}"
STAGE_DIR="$(mktemp -d "${WORK_BASE}/zmap-install-XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT
trap 'rm -rf "${STAGE_DIR}"; exit 130' INT
trap 'rm -rf "${STAGE_DIR}"; exit 143' TERM

if [ -z "${TARGET}" ]; then
  if command -v cargo >/dev/null 2>&1; then
    echo "No prebuilt archive for ${OS}-${ARCH}; building from source via cargo..."
    CARGO_ROOT="${STAGE_DIR}/cargo-root"
    if [ "${VERSION}" = "latest" ]; then
      cargo install --git "https://github.com/${REPO_SLUG}.git" --locked --root "${CARGO_ROOT}"
    else
      cargo install --git "https://github.com/${REPO_SLUG}.git" --tag "${VERSION}" --locked --root "${CARGO_ROOT}"
    fi
    finish_install "${CARGO_ROOT}/bin/zmap"
    exit 0
  fi
  echo "Unsupported platform ${OS}-${ARCH} (install Rust/cargo to build from source)." >&2
  exit 1
fi

fetch_url() {
  src_url="$1"
  dst_file="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "${src_url}" -o "${dst_file}"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "${dst_file}" "${src_url}"
  else
    echo "Neither curl nor wget is installed." >&2
    exit 1
  fi
}

ARCHIVE="zmap-${TARGET}.tar.gz"
if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO_SLUG}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"
fi

fetch_url "${BASE_URL}/${ARCHIVE}" "${STAGE_DIR}/${ARCHIVE}"
fetch_url "${BASE_URL}/SHA256SUMS" "${STAGE_DIR}/SHA256SUMS"

EXPECTED_SUM="$(awk -v f="${ARCHIVE}" '{ sub(/\r$/, ""); if ($2 == f || $2 == ("*" f)) { print $1; exit } }' "${STAGE_DIR}/SHA256SUMS")"
if [ -z "${EXPECTED_SUM}" ]; then
  echo "Checksum entry for ${ARCHIVE} missing from SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SUM="$(sha256sum "${STAGE_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SUM="$(shasum -a 256 "${STAGE_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v sha256 >/dev/null 2>&1; then
  ACTUAL_SUM="$(sha256 -q "${STAGE_DIR}/${ARCHIVE}")"
else
  echo "No SHA-256 tool (sha256sum, shasum, or sha256) found to verify archive." >&2
  exit 1
fi

if [ "${ACTUAL_SUM}" != "${EXPECTED_SUM}" ]; then
  echo "SHA-256 mismatch for ${ARCHIVE}: expected ${EXPECTED_SUM}, got ${ACTUAL_SUM}" >&2
  exit 1
fi

tar -xzf "${STAGE_DIR}/${ARCHIVE}" -C "${STAGE_DIR}"
EXTRACTED_BIN=""
if [ -f "${STAGE_DIR}/zmap" ]; then
  EXTRACTED_BIN="${STAGE_DIR}/zmap"
else
  for cand in "${STAGE_DIR}"/*/zmap; do
    if [ -f "${cand}" ]; then
      EXTRACTED_BIN="${cand}"
      break
    fi
  done
fi
if [ -z "${EXTRACTED_BIN}" ]; then
  echo "Archive ${ARCHIVE} did not contain a zmap binary" >&2
  exit 1
fi

finish_install "${EXTRACTED_BIN}"
