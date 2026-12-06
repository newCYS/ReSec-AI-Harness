#!/bin/sh
# install.sh — One-command installer for ReSec AI (`resec`).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/newCYS/ReSec-AI-Harness/main/install.sh | sh
#
# Environment overrides:
#   RESEC_REPO         GitHub owner/repo (default: newCYS/ReSec-AI-Harness)
#   RESEC_VERSION      Specific release version/tag (e.g. 0.10.0 or v0.10.0)
#   RESEC_INSTALL_DIR  Destination bin directory (default: $HOME/.local/bin)
#   RESEC_FROM_SOURCE  Set to 1 to force `cargo install --git` source build
set -eu

REPO="${RESEC_REPO:-newCYS/ReSec-AI-Harness}"
INSTALL_DIR="${RESEC_INSTALL_DIR:-${HOME}/.local/bin}"
REQUESTED_VERSION="${RESEC_VERSION:-}"
FROM_SOURCE="${RESEC_FROM_SOURCE:-0}"

while [ $# -gt 0 ]; do
  case "$1" in
    --from-source) FROM_SOURCE=1 ;;
    --version)
      [ $# -ge 2 ] || { echo "install.sh: --version requires an argument" >&2; exit 1; }
      REQUESTED_VERSION="$2"
      shift
      ;;
    --install-dir)
      [ $# -ge 2 ] || { echo "install.sh: --install-dir requires an argument" >&2; exit 1; }
      INSTALL_DIR="$2"
      shift
      ;;
    -h|--help)
      cat <<'EOF'
ReSec AI Installer

Usage:
  curl -fsSL https://raw.githubusercontent.com/newCYS/ReSec-AI-Harness/main/install.sh | sh
  install.sh [--version <tag>] [--install-dir <dir>] [--from-source]
EOF
      exit 0
      ;;
    *)
      echo "install.sh: unknown option: $1" >&2
      exit 1
      ;;
  esac
  shift
done

say() {
  printf '%s\n' "$*" >&2
}

die() {
  printf 'install.sh: error: %s\n' "$1" >&2
  exit 1
}

detect_platform() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os:$arch" in
    Darwin:arm64|Darwin:aarch64)
      PLATFORM="darwin-arm64"
      BIN_NAME="resec"
      ;;
    Darwin:x86_64)
      PLATFORM="darwin-x64"
      BIN_NAME="resec"
      ;;
    Linux:x86_64)
      PLATFORM="linux-x64"
      BIN_NAME="resec"
      ;;
    Linux:aarch64|Linux:arm64)
      PLATFORM="linux-arm64"
      BIN_NAME="resec"
      ;;
    MINGW64_NT*:x86_64|MINGW_NT*:x86_64|MSYS_NT*:x86_64|CYGWIN_NT*:x86_64)
      PLATFORM="win32-x64"
      BIN_NAME="resec.exe"
      ;;
    *)
      die "unsupported host platform: ${os} ${arch}"
      ;;
  esac
}

verify_sha256() {
  file_path="$1"
  expected_hash="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    actual_hash="$(sha256sum "$file_path" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual_hash="$(shasum -a 256 "$file_path" | awk '{print $1}')"
  elif command -v openssl >/dev/null 2>&1; then
    actual_hash="$(openssl dgst -sha256 "$file_path" | awk '{print $NF}')"
  else
    die "cannot verify SHA-256 checksum (sha256sum, shasum, or openssl not found)"
  fi

  if [ "$actual_hash" != "$expected_hash" ]; then
    die "SHA-256 checksum mismatch for ${file_path} (expected ${expected_hash}, got ${actual_hash})"
  fi
}

resolve_latest_tag() {
  if [ -n "$REQUESTED_VERSION" ]; then
    case "$REQUESTED_VERSION" in
      v*) TAG="$REQUESTED_VERSION" ;;
      *) TAG="v${REQUESTED_VERSION}" ;;
    esac
    return 0
  fi

  final_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
  case "$final_url" in
    */releases/tag/*)
      TAG="${final_url##*/releases/tag/}"
      TAG="${TAG%%/*}"
      return 0
      ;;
  esac

  api_tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
  if [ -n "$api_tag" ]; then
    TAG="$api_tag"
    return 0
  fi

  TAG=""
  return 1
}

install_from_release() {
  resolve_latest_tag || return 1
  VERSION="${TAG#v}"
  ARCHIVE="resec-${VERSION}-${PLATFORM}.tar.gz"
  BASE_DOWNLOAD="https://github.com/${REPO}/releases/download/${TAG}"

  say "Downloading ReSec AI ${TAG} (${PLATFORM})..."
  if ! curl -fsSL "${BASE_DOWNLOAD}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}" 2>/dev/null; then
    return 1
  fi
  if ! curl -fsSL "${BASE_DOWNLOAD}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS" 2>/dev/null; then
    return 1
  fi

  expected_hash="$(awk -v file="$ARCHIVE" '$2 == file || $2 == ("./" file) {print $1; exit}' "${TMP_DIR}/SHA256SUMS")"
  [ -n "$expected_hash" ] || die "SHA256SUMS missing checksum entry for ${ARCHIVE}"

  verify_sha256 "${TMP_DIR}/${ARCHIVE}" "$expected_hash"
  say "Verified SHA-256 checksum."

  mkdir -p "${TMP_DIR}/unpack"
  tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/unpack"

  found_bin=""
  if [ -f "${TMP_DIR}/unpack/${BIN_NAME}" ]; then
    found_bin="${TMP_DIR}/unpack/${BIN_NAME}"
  else
    found_bin="$(find "${TMP_DIR}/unpack" -type f -name "$BIN_NAME" | head -n 1 || true)"
  fi
  [ -n "$found_bin" ] || die "archive ${ARCHIVE} did not contain ${BIN_NAME}"

  mkdir -p "$INSTALL_DIR"
  cp "$found_bin" "${INSTALL_DIR}/${BIN_NAME}.tmp"
  chmod +x "${INSTALL_DIR}/${BIN_NAME}.tmp"
  mv -f "${INSTALL_DIR}/${BIN_NAME}.tmp" "${INSTALL_DIR}/${BIN_NAME}"
  return 0
}

install_from_cargo_source() {
  command -v cargo >/dev/null 2>&1 || die "no prebuilt release found for ${PLATFORM} and \`cargo\` is not installed; install Rust (https://rustup.rs) or publish release artifacts first"
  say "Building ReSec AI from source via cargo (${REPO})..."
  mkdir -p "${TMP_DIR}/cargo-root"
  if [ -n "$REQUESTED_VERSION" ]; then
    case "$REQUESTED_VERSION" in
      v*) git_tag="$REQUESTED_VERSION" ;;
      *) git_tag="v${REQUESTED_VERSION}" ;;
    esac
    cargo install --git "https://github.com/${REPO}.git" --tag "$git_tag" --locked --force --root "${TMP_DIR}/cargo-root" resec-cli
  else
    cargo install --git "https://github.com/${REPO}.git" --branch main --locked --force --root "${TMP_DIR}/cargo-root" resec-cli
  fi

  built_bin="${TMP_DIR}/cargo-root/bin/${BIN_NAME}"
  [ -f "$built_bin" ] || die "cargo build succeeded but ${BIN_NAME} was not found at ${built_bin}"
  mkdir -p "$INSTALL_DIR"
  cp "$built_bin" "${INSTALL_DIR}/${BIN_NAME}.tmp"
  chmod +x "${INSTALL_DIR}/${BIN_NAME}.tmp"
  mv -f "${INSTALL_DIR}/${BIN_NAME}.tmp" "${INSTALL_DIR}/${BIN_NAME}"
}

main() {
  command -v curl >/dev/null 2>&1 || die "curl is required"
  detect_platform

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/resec-install.XXXXXX")"
  trap 'rm -rf "${TMP_DIR:-}"' EXIT HUP INT TERM

  say "Installing ReSec AI for ${PLATFORM} into ${INSTALL_DIR}..."
  if [ "$FROM_SOURCE" = "1" ]; then
    install_from_cargo_source
  else
    if ! install_from_release; then
      say "Prebuilt release archive unavailable; falling back to source build..."
      install_from_cargo_source
    fi
  fi

  installed_ver="$("${INSTALL_DIR}/${BIN_NAME}" --version 2>/dev/null || echo "installed")"
  say "Installed: ${INSTALL_DIR}/${BIN_NAME} (${installed_ver})"

  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      say ""
      say "Add ReSec AI to your PATH by appending this to your shell profile:"
      say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
}

main
