#!/usr/bin/env bash
set -euo pipefail

GAG_BIN_BASE="${GAG_BIN_BASE:-https://github.com/peter061112/gag/releases/download}"
GAG_VERSION="${GAG_VERSION:-latest}"
GAG_INSTALL_DIR="${GAG_INSTALL_DIR:-${HOME}/.local/bin}"
NO_ALIAS=0
FORCE_ALIAS=0

usage() {
  cat <<'EOF'
Usage: scripts/install.sh [options]

Download, verify (SHA256SUMS), and install the gag CLI binary with a
collision-safe optional single-letter alias `g`.

Environment variables:
  GAG_BIN_BASE      Release download base URL
                    (default: https://github.com/peter061112/gag/releases/download)
  GAG_VERSION       Version tag to install (default: latest)
  GAG_INSTALL_DIR   Destination directory (default: $HOME/.local/bin)

Options:
  --version <ver>       Version to install (overrides GAG_VERSION)
  --install-dir <dir>   Destination directory (overrides GAG_INSTALL_DIR)
  --base-url <url>      Download base URL (overrides GAG_BIN_BASE)
  --no-alias            Do not create the `g` symlink alias
  --force-alias         Replace an existing `g` in install-dir even if it is not gag
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires a value" >&2; exit 2; }
      GAG_VERSION="$2"
      shift 2
      ;;
    --install-dir)
      [[ $# -ge 2 ]] || { echo "error: --install-dir requires a value" >&2; exit 2; }
      GAG_INSTALL_DIR="$2"
      shift 2
      ;;
    --base-url)
      [[ $# -ge 2 ]] || { echo "error: --base-url requires a value" >&2; exit 2; }
      GAG_BIN_BASE="$2"
      shift 2
      ;;
    --no-alias)
      NO_ALIAS=1
      shift
      ;;
    --force-alias)
      FORCE_ALIAS=1
      shift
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

validate_url() {
  local url="$1"
  case "${url}" in
    http://*:*@*|http://*/*@*)
      echo "error: refusing download URL with embedded credentials: ${url}" >&2
      exit 2
      ;;
    https://*|file://*|http://localhost:*|http://localhost/*|http://127.0.0.1:*|http://127.0.0.1/*)
      return 0
      ;;
    *)
      echo "error: refusing insecure or unsupported download URL: ${url} (HTTPS required)" >&2
      exit 2
      ;;
  esac
}

download_file() {
  local url="$1"
  local dest="$2"
  validate_url "${url}"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 --connect-timeout 10 -o "${dest}" "${url}"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "${dest}" "${url}"
  else
    echo "error: curl or wget is required to download release artifacts" >&2
    exit 1
  fi
}

sha256_file() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target}" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum is available for checksum verification" >&2
    exit 1
  fi
}

detect_os() {
  local raw
  raw="$(uname -s)"
  case "${raw}" in
    Linux) echo "linux" ;;
    Darwin) echo "darwin" ;;
    *)
      echo "error: unsupported OS '${raw}' (use install.ps1 on Windows)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "${raw}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "error: unsupported CPU architecture '${raw}'" >&2
      exit 1
      ;;
  esac
}

resolve_version() {
  if [[ "${GAG_VERSION}" != "latest" ]]; then
    echo "${GAG_VERSION}"
    return 0
  fi

  local api_url="https://api.github.com/repos/peter061112/gag/releases/latest"
  local meta_file="$1"
  download_file "${api_url}" "${meta_file}"
  local tag
  tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${meta_file}" | head -n 1)"
  if [[ -z "${tag}" ]]; then
    echo "error: failed to resolve latest release tag; specify --version explicitly" >&2
    exit 1
  fi
  echo "${tag}"
}

is_gag_command() {
  local candidate="$1"
  local installed_bin="$2"

  if [[ -L "${candidate}" ]]; then
    local link_target
    link_target="$(readlink "${candidate}" || true)"
    if [[ "${link_target}" == "${installed_bin}" || "${link_target}" == "gag" || "${link_target}" == "./gag" ]]; then
      return 0
    fi
  fi

  if [[ -x "${candidate}" ]]; then
    local ver_out
    ver_out="$("${candidate}" --version 2>/dev/null || true)"
    case "${ver_out}" in
      "gag "*)
        return 0
        ;;
    esac
  fi

  return 1
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
BASE_URL="${GAG_BIN_BASE%/}"
validate_url "${BASE_URL}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

TAG_VERSION="$(resolve_version "${TMP_DIR}/release.json")"
ARCHIVE_VERSION="${TAG_VERSION#v}"
ARCHIVE_NAME="gag_${ARCHIVE_VERSION}_${OS}_${ARCH}.tar.gz"

# Support both GitHub tag-prefixed layout (<base>/<tag>/<file>) and flat mirror bases.
if [[ "${BASE_URL}" == *"releases/download" ]]; then
  RELEASE_BASE="${BASE_URL}/${TAG_VERSION}"
else
  RELEASE_BASE="${BASE_URL}"
fi

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS"

echo "downloading ${ARCHIVE_NAME} from ${RELEASE_BASE}"
download_file "${RELEASE_BASE}/${ARCHIVE_NAME}" "${ARCHIVE_PATH}"
download_file "${RELEASE_BASE}/SHA256SUMS" "${SUMS_PATH}"

EXPECTED_SHA="$(awk -v name="${ARCHIVE_NAME}" '$2 == name || $2 == "*" name { print $1; exit }' "${SUMS_PATH}")"
if [[ -z "${EXPECTED_SHA}" ]]; then
  echo "error: ${ARCHIVE_NAME} not found in SHA256SUMS" >&2
  exit 1
fi

ACTUAL_SHA="$(sha256_file "${ARCHIVE_PATH}")"
if [[ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE_NAME}" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "verified SHA-256 (${ACTUAL_SHA})"

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "${EXTRACT_DIR}"
tar -xzf "${ARCHIVE_PATH}" -C "${EXTRACT_DIR}"

if [[ ! -f "${EXTRACT_DIR}/gag" ]]; then
  echo "error: extracted archive did not contain 'gag' binary" >&2
  exit 1
fi
chmod 0755 "${EXTRACT_DIR}/gag"

# Self-check staged binary before installing.
STAGED_VERSION="$("${EXTRACT_DIR}/gag" --version)"
echo "staged binary verified: ${STAGED_VERSION}"

mkdir -p "${GAG_INSTALL_DIR}"
INSTALL_BIN="${GAG_INSTALL_DIR}/gag"
STAGED_DEST="${GAG_INSTALL_DIR}/.gag.tmp.$$"
cp "${EXTRACT_DIR}/gag" "${STAGED_DEST}"
chmod 0755 "${STAGED_DEST}"
mv -f "${STAGED_DEST}" "${INSTALL_BIN}"
echo "installed ${INSTALL_BIN}"

if [[ "${NO_ALIAS}" -eq 1 ]]; then
  echo "skipping 'g' alias (--no-alias)"
  exit 0
fi

ALIAS_PATH="${GAG_INSTALL_DIR}/g"
EXISTING_PATH_G="$(command -v g 2>/dev/null || true)"

if [[ -e "${ALIAS_PATH}" || -L "${ALIAS_PATH}" ]]; then
  if is_gag_command "${ALIAS_PATH}" "${INSTALL_BIN}"; then
    ln -sf "${INSTALL_BIN}" "${ALIAS_PATH}"
    echo "updated alias ${ALIAS_PATH} -> ${INSTALL_BIN}"
  elif [[ "${FORCE_ALIAS}" -eq 1 ]]; then
    ln -sf "${INSTALL_BIN}" "${ALIAS_PATH}"
    echo "replaced existing ${ALIAS_PATH} with alias to ${INSTALL_BIN} (--force-alias)"
  else
    echo "warning: ${ALIAS_PATH} already exists and is not gag; skipping 'g' alias (use --force-alias to replace)" >&2
  fi
elif [[ -n "${EXISTING_PATH_G}" ]] && ! is_gag_command "${EXISTING_PATH_G}" "${INSTALL_BIN}"; then
  if [[ "${FORCE_ALIAS}" -eq 1 ]]; then
    ln -sf "${INSTALL_BIN}" "${ALIAS_PATH}"
    echo "created alias ${ALIAS_PATH} -> ${INSTALL_BIN} (--force-alias; shadows ${EXISTING_PATH_G} if ${GAG_INSTALL_DIR} precedes it in PATH)"
  else
    echo "warning: command 'g' already exists at ${EXISTING_PATH_G} and is not gag; skipping 'g' alias (use --force-alias to override)" >&2
  fi
else
  ln -sf "${INSTALL_BIN}" "${ALIAS_PATH}"
  echo "created alias ${ALIAS_PATH} -> ${INSTALL_BIN}"
fi
