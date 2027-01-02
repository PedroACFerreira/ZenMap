#!/bin/sh
# ZenMap (zmap) universal POSIX /bin/sh installer
# Works on Debian (8/9/10/11/12/13+, dash), Ubuntu, RHEL/CentOS/Alma/Rocky 7+, Fedora, Alpine (BusyBox ash),
# Arch, NixOS, macOS (arm64/x86_64), and FreeBSD/OpenBSD/NetBSD (prebuilt or cargo fallback).
set -eu

REPO_SLUG="${ZMAP_GITHUB_REPO:-PedroACFerreira/ZenMap}"
INSTALL_DIR="${ZMAP_INSTALL_DIR:-${HOME}/.local/bin}"
WIRE_AGENTS=1
WIRE_SHIMS=1
AUTO_UPDATE=""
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
    --no-shims)
      WIRE_SHIMS=0
      shift
      ;;
    --bin-only|--no-wire-agents)
      WIRE_AGENTS=0
      WIRE_SHIMS=0
      shift
      ;;
    --auto-update)
      AUTO_UPDATE="on"
      shift
      ;;
    --no-auto-update)
      AUTO_UPDATE="off"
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
    removed_managed=0
    if [ -L "${target_shim}" ]; then
      link_dest="$(readlink "${target_shim}" 2>/dev/null || true)"
      case "${link_dest}" in
        zmap|*/zmap|zmap.exe|*/zmap.exe)
          rm -f "${target_shim}"
          removed_managed=1
          ;;
      esac
    elif [ -f "${target_shim}" ] && LC_ALL=C grep -q 'ZMAP_SELF_7C3E9A' "${target_shim}" 2>/dev/null; then
      rm -f "${target_shim}"
      removed_managed=1
    fi
    if { [ -e "${backup_shim}" ] || [ -L "${backup_shim}" ]; } && { [ "${removed_managed}" -eq 1 ] || [ ! -e "${target_shim}" ]; }; then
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
  tmp_bin="${INSTALL_DIR}/.zmap.tmp.$$"
  rm -f "${tmp_bin}"
  cp "${src_bin}" "${tmp_bin}"
  chmod 0755 "${tmp_bin}"
  mv -f "${tmp_bin}" "${INSTALL_DIR}/zmap"
  echo "Installed zmap to ${INSTALL_DIR}/zmap"
  if [ "${AUTO_UPDATE}" = "on" ]; then
    "${INSTALL_DIR}/zmap" --auto-update on >/dev/null 2>&1 || true
  elif [ "${AUTO_UPDATE}" = "off" ] || [ "${VERSION}" != "latest" ]; then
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
  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) echo "Note: add ${INSTALL_DIR} to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
  esac
}

if [ -f "$0" ] && [ "$(basename -- "$0")" = "install.sh" ] && [ "${VERSION}" = "latest" ] && [ -z "${ZMAP_FORCE_DOWNLOAD:-}" ]; then
  SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
  if [ -x "${SCRIPT_DIR}/zmap" ]; then
    if [ "${DRY_RUN}" -eq 1 ]; then
      echo "[dry-run] Would install local ${SCRIPT_DIR}/zmap into ${INSTALL_DIR}/zmap"
      exit 0
    fi
    finish_install "${SCRIPT_DIR}/zmap"
    exit 0
  fi
fi

has_glibc_228() {
  command -v ldd >/dev/null 2>&1 || return 1
  ldd_out="$(ldd --version 2>&1 | head -n 1 || true)"
  case "${ldd_out}" in
    *musl*|*MUSL*) return 1 ;;
  esac
  printf '%s\n' "${ldd_out}" | awk '
    match($0, /[0-9]+\.[0-9]+$/) {
      v = substr($0, RSTART, RLENGTH)
      split(v, p, ".")
      maj = p[1] + 0
      min = p[2] + 0
      if (maj > 2 || (maj == 2 && min >= 28)) exit 0
    }
    { exit 1 }
  '
}

OS="$(uname -s)"
ARCH="$(uname -m)"
TARGET=""
FALLBACK_TARGET=""
case "${OS}" in
  Linux)
    LINUX_ARCH=""
    case "${ARCH}" in
      x86_64|amd64)  LINUX_ARCH="x86_64" ;;
      aarch64|arm64) LINUX_ARCH="aarch64" ;;
    esac
    if [ -n "${LINUX_ARCH}" ]; then
      if has_glibc_228; then
        TARGET="${LINUX_ARCH}-unknown-linux-gnu"
        FALLBACK_TARGET="${LINUX_ARCH}-unknown-linux-musl"
      else
        TARGET="${LINUX_ARCH}-unknown-linux-musl"
      fi
    fi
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
CAND_TMP="${TMPDIR:-}"
case "${CAND_TMP}" in
  ""|/tmp*|/var/tmp*|/private/tmp*|/private/var/tmp*|/*/shm*)
    WORK_BASE="${XDG_CACHE_HOME:-${HOME}/.cache}/scratch"
    ;;
  *)
    WORK_BASE="${CAND_TMP}"
    ;;
esac
mkdir -p "${WORK_BASE}"
chmod 0700 "${WORK_BASE}" 2>/dev/null || true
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

if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO_SLUG}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"
fi

fetch_url "${BASE_URL}/SHA256SUMS" "${STAGE_DIR}/SHA256SUMS"

stage_and_verify_target() {
  cand_target="$1"
  archive="zmap-${cand_target}.tar.gz"
  sub_stage="${STAGE_DIR}/${cand_target}"
  mkdir -p "${sub_stage}"

  expected_sum="$(awk -v f="${archive}" '{ sub(/\r$/, ""); if ($2 == f || $2 == ("*" f)) { print tolower($1); exit } }' "${STAGE_DIR}/SHA256SUMS")"
  if [ -z "${expected_sum}" ]; then
    return 1
  fi
  fetch_url "${BASE_URL}/${archive}" "${sub_stage}/${archive}" || return 1

  if command -v sha256sum >/dev/null 2>&1; then
    actual_sum="$(sha256sum "${sub_stage}/${archive}" | awk '{ print tolower($1) }')"
  elif command -v shasum >/dev/null 2>&1; then
    actual_sum="$(shasum -a 256 "${sub_stage}/${archive}" | awk '{ print tolower($1) }')"
  elif command -v sha256 >/dev/null 2>&1; then
    actual_sum="$(sha256 -q "${sub_stage}/${archive}" | tr 'A-F' 'a-f')"
  else
    echo "No SHA-256 tool (sha256sum, shasum, or sha256) found to verify archive." >&2
    exit 1
  fi

  if [ "${actual_sum}" != "${expected_sum}" ]; then
    echo "SHA-256 mismatch for ${archive}: expected ${expected_sum}, got ${actual_sum}" >&2
    exit 1
  fi

  if tar_list="$(tar -tzf "${sub_stage}/${archive}" 2>/dev/null)"; then
    printf '%s\n' "${tar_list}" | awk '/^[/\\ ]|(^|[/\\])\.\.([/\\]|$)/ { exit 1 }' || {
      echo "Refusing ${archive}: archive contains unsafe paths." >&2
      exit 1
    }
    tar -xzf "${sub_stage}/${archive}" -C "${sub_stage}" || return 1
  elif command -v gzip >/dev/null 2>&1; then
    gzip -dc "${sub_stage}/${archive}" > "${sub_stage}/pkg.tar" || return 1
    tar -tf "${sub_stage}/pkg.tar" | awk '/^[/\\ ]|(^|[/\\])\.\.([/\\]|$)/ { exit 1 }' || {
      echo "Refusing ${archive}: archive contains unsafe paths." >&2
      exit 1
    }
    tar -xf "${sub_stage}/pkg.tar" -C "${sub_stage}" || return 1
    rm -f "${sub_stage}/pkg.tar"
  else
    return 1
  fi
  EXTRACTED_BIN=""
  if [ -f "${sub_stage}/zmap" ]; then
    EXTRACTED_BIN="${sub_stage}/zmap"
  else
    for cand in "${sub_stage}"/*/zmap; do
      if [ -f "${cand}" ]; then
        EXTRACTED_BIN="${cand}"
        break
      fi
    done
  fi
  if [ -z "${EXTRACTED_BIN}" ]; then
    return 1
  fi
  chmod 0755 "${EXTRACTED_BIN}"
  ZMAP_AUTOUPDATE_CHILD=1 "${EXTRACTED_BIN}" --version >/dev/null 2>&1 || return 1
  return 0
}

EXTRACTED_BIN=""
if ! stage_and_verify_target "${TARGET}"; then
  if [ -n "${FALLBACK_TARGET}" ] && stage_and_verify_target "${FALLBACK_TARGET}"; then
    :
  else
    echo "Failed to download or verify a runnable zmap archive for ${TARGET}${FALLBACK_TARGET:+ (or ${FALLBACK_TARGET})}" >&2
    exit 1
  fi
fi

finish_install "${EXTRACTED_BIN}"
