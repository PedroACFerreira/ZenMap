#!/usr/bin/env bash
# Verifies (--check) or updates repository slug URLs across Cargo.toml, README.md,
# SECURITY.md, install scripts, and site/index.html.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILES=(Cargo.toml README.md SECURITY.md scripts/install.sh scripts/install.ps1 site/index.html)

if [[ $# -eq 1 && "$1" == "--check" ]]; then
  canon="$(sed -n 's|^repository = "https://github.com/\([^"]*\)"|\1|p' "${ROOT}/Cargo.toml" | head -n 1)"
  if [[ -z "${canon}" ]]; then
    echo "error: missing repository URL in Cargo.toml" >&2
    exit 1
  fi
  for rel in "${FILES[@]}"; do
    target="${ROOT}/${rel}"
    if [[ -f "${target}" ]] && ! grep -Fq "${canon}" "${target}"; then
      echo "error: ${rel} does not reference canonical slug ${canon}" >&2
      exit 1
    fi
  done
  echo "Repository slug consistent across tracked files: ${canon}"
  exit 0
fi

if [[ $# -ne 1 || ! "$1" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "Usage: $0 <--check | owner/repo>" >&2
  exit 2
fi

SLUG="$1"
OLD="$(sed -n 's|^repository = "https://github.com/\([^"]*\)"|\1|p' "${ROOT}/Cargo.toml" | head -n 1)"
for rel in "${FILES[@]}"; do
  target="${ROOT}/${rel}"
  if [[ -f "${target}" ]]; then
    if [[ -n "${OLD}" ]]; then
      sed -i "s|${OLD}|${SLUG}|g" "${target}"
    fi
    sed -i "s|OWNER/ZenMap|${SLUG}|g" "${target}"
  fi
done
echo "Updated repository slug to ${SLUG}"
