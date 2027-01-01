#!/bin/sh
set -eu

DEFAULT_REPO="fakoli/anvil-state-rs"
VERSION="${ANVIL_RS_VERSION:-latest}"
INSTALL_DIR="${ANVIL_RS_INSTALL_DIR:-}"
REPO="${ANVIL_RS_REPO:-${DEFAULT_REPO}}"
BASE_URL="${ANVIL_RS_BASE_URL:-}"

usage() {
  cat <<'EOF'
Install anvil-rs from GitHub Releases on Linux or macOS. On Windows, use a Linux container.

Usage:
  install.sh [OPTIONS]

Options:
  --version <vX.Y.Z|latest>  Release tag to install (default: latest; env: ANVIL_RS_VERSION)
  --install-dir <dir>        Destination directory for anvil-rs (default: $HOME/.local/bin; env: ANVIL_RS_INSTALL_DIR)
  --repo <owner/name>        GitHub repository slug (default: fakoli/anvil-state-rs; env: ANVIL_RS_REPO)
  --base-url <url>           Direct archive and SHA256SUMS.txt base URL override (env: ANVIL_RS_BASE_URL)
  -h, --help                 Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "ERROR: --version requires a value" >&2; exit 1; }
      VERSION="$2"
      shift 2
      ;;
    --install-dir)
      [ -n "${2:-}" ] || { echo "ERROR: --install-dir requires a value" >&2; exit 1; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --repo)
      [ "$#" -ge 2 ] || { echo "ERROR: --repo requires a value" >&2; exit 1; }
      REPO="$2"
      shift 2
      ;;
    --base-url)
      [ "$#" -ge 2 ] || { echo "ERROR: --base-url requires a value" >&2; exit 1; }
      BASE_URL="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required command not found: $1" >&2
    exit 1
  fi
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    Linux:x86_64|Linux:amd64)
      printf '%s\n' "x86_64-unknown-linux-gnu"
      ;;
    Linux:aarch64|Linux:arm64)
      printf '%s\n' "aarch64-unknown-linux-gnu"
      ;;
    Darwin:arm64|Darwin:aarch64)
      printf '%s\n' "aarch64-apple-darwin"
      ;;
    Darwin:x86_64|Darwin:amd64)
      printf '%s\n' "x86_64-apple-darwin"
      ;;
    *)
      echo "ERROR: unsupported platform (${os} ${arch}). Native installs require Linux or macOS on x86_64 or arm64. On Windows, use a Linux container." >&2
      exit 1
      ;;
  esac
}

compute_sha256() {
  file_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print tolower($1)}'
  else
    echo "ERROR: neither sha256sum nor shasum is available to verify archive integrity" >&2
    exit 1
  fi
}

need_cmd uname
TARGET="$(detect_target)"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/.local/bin}"
for cmd in curl tar mktemp awk sed head; do
  need_cmd "$cmd"
done

if [ "$VERSION" = "latest" ]; then
  if [ -n "$BASE_URL" ]; then
    echo "ERROR: --base-url requires an explicit --version (not 'latest')" >&2
    exit 1
  fi
  api_url="https://api.github.com/repos/${REPO}/releases/latest"
  if release_json="$(curl -fsSL -H "Accept: application/vnd.github+json" -H "User-Agent: anvil-rs-installer" "$api_url" 2>/dev/null)"; then
    TAG="$(printf '%s' "$release_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  else
    TAG=""
  fi
  if [ -z "$TAG" ]; then
    redirect_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' -H "User-Agent: anvil-rs-installer" "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
    TAG="$(printf '%s' "$redirect_url" | sed -n 's|.*/releases/tag/\([^/?#]*\).*|\1|p')"
  fi
  if [ -z "$TAG" ]; then
    echo "ERROR: could not resolve latest release tag from ${api_url} or https://github.com/${REPO}/releases/latest" >&2
    exit 1
  fi
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *) TAG="v${VERSION}" ;;
  esac
fi

VERSION_NO_V="${TAG#v}"
case "$VERSION_NO_V" in
  ""|*/*|*..*)
    echo "ERROR: invalid release version: ${TAG}" >&2
    exit 1
    ;;
esac

ARCHIVE="anvil-rs-${VERSION_NO_V}-${TARGET}.tar.gz"

if [ -n "$BASE_URL" ]; then
  DOWNLOAD_BASE="${BASE_URL%/}"
else
  DOWNLOAD_BASE="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR="$(mktemp -d)"
TMP_INSTALL=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$TMP_INSTALL" ]; then
    rm -f "$TMP_INSTALL"
  fi
}
trap cleanup EXIT INT TERM

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"

echo "Downloading ${ARCHIVE} (${TAG})..."
curl -fsSL "${DOWNLOAD_BASE}/${ARCHIVE}" -o "$ARCHIVE_PATH"
curl -fsSL "${DOWNLOAD_BASE}/SHA256SUMS.txt" -o "$SUMS_PATH"

EXPECTED_SHA="$(awk -v name="$ARCHIVE" '
  NF >= 2 {
    candidate = $2
    sub(/^\*/, "", candidate)
    if (candidate == name) {
      print tolower($1)
      exit
    }
  }
' "$SUMS_PATH")"

if [ -z "$EXPECTED_SHA" ]; then
  echo "ERROR: checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt" >&2
  exit 1
fi

ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_PATH")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "ERROR: SHA-256 checksum mismatch for ${ARCHIVE}" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi

mkdir -p "$TMP_DIR/extract"
tar -xzf "$ARCHIVE_PATH" -C "$TMP_DIR/extract"

EXTRACTED_BIN="${TMP_DIR}/extract/anvil-rs-${VERSION_NO_V}-${TARGET}/anvil-rs"
if [ ! -f "$EXTRACTED_BIN" ]; then
  echo "ERROR: expected binary not found inside archive: anvil-rs-${VERSION_NO_V}-${TARGET}/anvil-rs" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
TMP_INSTALL="$(mktemp "${INSTALL_DIR}/.anvil-rs.tmp.XXXXXX")"
cp "$EXTRACTED_BIN" "$TMP_INSTALL"
chmod 0755 "$TMP_INSTALL"
mv -f "$TMP_INSTALL" "${INSTALL_DIR}/anvil-rs"
TMP_INSTALL=""

INSTALLED_VERSION="$("${INSTALL_DIR}/anvil-rs" --version)"
echo "Installed ${INSTALLED_VERSION} to ${INSTALL_DIR}/anvil-rs"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    echo "Note: ${INSTALL_DIR} is not on your PATH. Add it to your shell profile:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
