#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PLATFORMS="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
BUILD_TAGS=""
OUT_DIR="${REPO_ROOT}/dist"
VERSION="0.2.0-dev"
COMMIT=""
BUILD_DATE="unknown"

usage() {
  cat <<'EOF'
Usage: scripts/build.sh [options]

Build deterministic static release archives and SHA256SUMS for gag.

Options:
  --platforms <csv>   Comma-separated os/arch list
                      (default: linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64)
  --tags <tags>       Go build tags (e.g. noembedui)
  --out-dir <dir>     Output directory for archives and SHA256SUMS (default: ./dist)
  --version <ver>     Version string injected into buildinfo.Version (default: 0.2.0-dev)
  --commit <sha>      Commit string injected into buildinfo.Commit (default: git HEAD short SHA or unknown)
  --build-date <str>  Fixed build date metadata string (default: unknown; keep fixed for reproducibility)
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --platforms)
      [[ $# -ge 2 ]] || { echo "error: --platforms requires a value" >&2; exit 2; }
      PLATFORMS="$2"
      shift 2
      ;;
    --tags)
      [[ $# -ge 2 ]] || { echo "error: --tags requires a value" >&2; exit 2; }
      BUILD_TAGS="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a value" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires a value" >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --commit)
      [[ $# -ge 2 ]] || { echo "error: --commit requires a value" >&2; exit 2; }
      COMMIT="$2"
      shift 2
      ;;
    --build-date)
      [[ $# -ge 2 ]] || { echo "error: --build-date requires a value" >&2; exit 2; }
      BUILD_DATE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${COMMIT}" ]]; then
  if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    COMMIT="$(git -C "${REPO_ROOT}" rev-parse --short=12 HEAD 2>/dev/null || echo "unknown")"
  else
    COMMIT="unknown"
  fi
fi

# Strip optional leading v from archive version naming while preserving exact buildinfo version.
ARCHIVE_VERSION="${VERSION#v}"

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

sha256_file() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target}" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum is available" >&2
    exit 1
  fi
}

create_tar_gz() {
  local stage_dir="$1"
  local archive_path="$2"
  local bin_name="$3"

  if tar --version 2>/dev/null | grep -q "GNU tar"; then
    tar --sort=name \
      --mtime='UTC 1980-01-01 00:00:00' \
      --owner=0 --group=0 --numeric-owner \
      -cf - -C "${stage_dir}" LICENSE README.md "${bin_name}" \
      | gzip -n -9 > "${archive_path}"
  else
    COPYFILE_DISABLE=1 tar \
      --uid 0 --gid 0 --uname "" --gname "" \
      -cf - -C "${stage_dir}" LICENSE README.md "${bin_name}" \
      | gzip -n -9 > "${archive_path}"
  fi
}

create_zip() {
  local stage_dir="$1"
  local archive_path="$2"
  local bin_name="$3"

  if command -v python3 >/dev/null 2>&1; then
    python3 - "${stage_dir}" "${archive_path}" LICENSE README.md "${bin_name}" <<'PY'
import os
import stat
import sys
import zipfile

stage_dir, archive_path = sys.argv[1], sys.argv[2]
names = sys.argv[3:]

with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for name in names:
        full_path = os.path.join(stage_dir, name)
        with open(full_path, "rb") as fh:
            data = fh.read()
        mode = stat.S_IFREG | (0o755 if name.endswith(".exe") else 0o644)
        zi = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.create_system = 3
        zi.external_attr = mode << 16
        zf.writestr(zi, data)
PY
  elif command -v zip >/dev/null 2>&1; then
    (
      cd "${stage_dir}"
      zip -X -q -9 "${archive_path}" LICENSE README.md "${bin_name}"
    )
  else
    echo "error: neither python3 nor zip is available to build deterministic .zip archives" >&2
    exit 1
  fi
}

LDFLAGS="-s -w -buildid= -X github.com/peter061112/gag/internal/buildinfo.Version=${VERSION} -X github.com/peter061112/gag/internal/buildinfo.Commit=${COMMIT} -X github.com/peter061112/gag/internal/buildinfo.BuildDate=${BUILD_DATE}"

IFS=',' read -r -a TARGETS <<< "${PLATFORMS}"
BUILT_ARCHIVES=()

for target in "${TARGETS[@]}"; do
  target="${target//[[:space:]]/}"
  [[ -n "${target}" ]] || continue

  if [[ "${target}" != */* ]]; then
    echo "error: invalid platform '${target}' (expected os/arch)" >&2
    exit 2
  fi

  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  BIN_NAME="gag"
  ARCHIVE_EXT="tar.gz"
  if [[ "${GOOS}" == "windows" ]]; then
    BIN_NAME="gag.exe"
    ARCHIVE_EXT="zip"
  fi

  STAGE_DIR="${WORK_DIR}/stage_${GOOS}_${GOARCH}"
  mkdir -p "${STAGE_DIR}"

  BUILD_ARGS=(-trimpath -buildvcs=false -ldflags "${LDFLAGS}")
  if [[ -n "${BUILD_TAGS}" ]]; then
    BUILD_ARGS+=(-tags "${BUILD_TAGS}")
  fi

  (
    cd "${REPO_ROOT}"
    CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" \
      go build "${BUILD_ARGS[@]}" -o "${STAGE_DIR}/${BIN_NAME}" ./cmd/gag
  )

  cp "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/LICENSE"
  cp "${REPO_ROOT}/README.md" "${STAGE_DIR}/README.md"
  chmod 0755 "${STAGE_DIR}/${BIN_NAME}"
  chmod 0644 "${STAGE_DIR}/LICENSE" "${STAGE_DIR}/README.md"
  TZ=UTC touch -t 198001010000.00 "${STAGE_DIR}/${BIN_NAME}" "${STAGE_DIR}/LICENSE" "${STAGE_DIR}/README.md"

  ARCHIVE_NAME="gag_${ARCHIVE_VERSION}_${GOOS}_${GOARCH}.${ARCHIVE_EXT}"
  ARCHIVE_PATH="${OUT_DIR}/${ARCHIVE_NAME}"
  rm -f "${ARCHIVE_PATH}"

  if [[ "${ARCHIVE_EXT}" == "zip" ]]; then
    create_zip "${STAGE_DIR}" "${ARCHIVE_PATH}" "${BIN_NAME}"
  else
    create_tar_gz "${STAGE_DIR}" "${ARCHIVE_PATH}" "${BIN_NAME}"
  fi

  BUILT_ARCHIVES+=("${ARCHIVE_NAME}")
  echo "built ${ARCHIVE_NAME}"
done

if [[ ${#BUILT_ARCHIVES[@]} -eq 0 ]]; then
  echo "error: no valid platforms specified" >&2
  exit 2
fi

SUMS_TMP="${WORK_DIR}/SHA256SUMS"
: > "${SUMS_TMP}"

while IFS= read -r archive_name; do
  [[ -n "${archive_name}" ]] || continue
  digest="$(sha256_file "${OUT_DIR}/${archive_name}")"
  printf '%s  %s\n' "${digest}" "${archive_name}" >> "${SUMS_TMP}"
done < <(printf '%s\n' "${BUILT_ARCHIVES[@]}" | LC_ALL=C sort)

mv -f "${SUMS_TMP}" "${OUT_DIR}/SHA256SUMS"
echo "wrote ${OUT_DIR}/SHA256SUMS"
