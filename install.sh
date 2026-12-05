#!/bin/sh
# Install or uninstall the gping multi-call CLI suite (gping, ghttp, gmtr, gtcp, gdns)
# from GitHub Releases of LeaflowNET/gping.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/LeaflowNET/gping/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/LeaflowNET/gping/main/install.sh | sh -s -- --uninstall

set -eu

REPO="LeaflowNET/gping"
VERSION="${GPING_VERSION:-}"
INSTALL_DIR="${GPING_INSTALL_DIR:-$HOME/.local/bin}"
NO_LINKS="${GPING_NO_LINKS:-0}"
UNINSTALL="${GPING_UNINSTALL:-0}"
PURGE="${GPING_PURGE:-0}"

say() {
  printf '%s\n' "$*"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

usage() {
  cat <<'EOF'
Install or uninstall the gping CLI suite (gping, ghttp, gmtr, gtcp, gdns).

Options:
  --version <ver>   Install a specific release tag (e.g. v0.1.0; default: latest)
  --dir <path>      Install directory (default: ~/.local/bin)
  --no-links        Do not create ghttp/gmtr/gtcp/gdns symlinks
  --uninstall       Remove gping and its multi-call symlinks
  --purge           With --uninstall, also remove shared leaflow credentials/config
  -h, --help        Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || die "--version requires an argument"
      VERSION="$2"
      shift 2
      ;;
    --dir)
      [ $# -ge 2 ] || die "--dir requires an argument"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --no-links)
      NO_LINKS=1
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --purge)
      PURGE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
done

if [ "$UNINSTALL" = "1" ]; then
  bin_path="$INSTALL_DIR/gping"
  if [ -x "$bin_path" ]; then
    if [ "$PURGE" = "1" ]; then
      exec "$bin_path" uninstall --yes --purge
    else
      exec "$bin_path" uninstall --yes
    fi
  fi
  removed=0
  for name in ghttp gmtr gtcp gdns; do
    p="$INSTALL_DIR/$name"
    if [ -L "$p" ]; then
      target=$(readlink "$p" 2>/dev/null || true)
      case "$target" in
        gping|*/gping)
          rm -f "$p"
          say "removed $p"
          removed=1
          ;;
      esac
    fi
  done
  if [ -e "$bin_path" ] || [ -L "$bin_path" ]; then
    rm -f "$bin_path"
    say "removed $bin_path"
    removed=1
  fi
  if [ "$removed" = "0" ]; then
    say "gping not found in $INSTALL_DIR"
  fi
  exit 0
fi

need_cmd curl
need_cmd tar

detect_os() {
  case "$(uname -s)" in
    Linux) echo "linux" ;;
    Darwin) echo "darwin" ;;
    *) die "unsupported OS: $(uname -s)" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    arm64|aarch64) echo "arm64" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "neither sha256sum nor shasum found to verify checksum"
  fi
}

resolve_latest_tag() {
  effective=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")
  case "$effective" in
    */releases/tag/*)
      printf '%s\n' "${effective##*/releases/tag/}"
      ;;
    *)
      die "failed to resolve latest release tag from $effective"
      ;;
  esac
}

OS=$(detect_os)
ARCH=$(detect_arch)

if [ -z "$VERSION" ]; then
  TAG=$(resolve_latest_tag)
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *) TAG="v$VERSION" ;;
  esac
fi

case "$TAG" in
  *[!0-9A-Za-z._-]*|""|*..*)
    die "invalid release tag: $TAG"
    ;;
esac

VER="${TAG#v}"
ARCHIVE="gping_${VER}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/$REPO/releases/download/$TAG"

TMPDIR=$(mktemp -d)
cleanup() {
  rm -rf "$TMPDIR"
}
trap cleanup EXIT INT TERM

say "Downloading $ARCHIVE ($TAG)..."
curl -fsSL "$BASE_URL/$ARCHIVE" -o "$TMPDIR/$ARCHIVE"
curl -fsSL "$BASE_URL/checksums.txt" -o "$TMPDIR/checksums.txt"

EXPECTED=$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "$TMPDIR/checksums.txt")
[ -n "$EXPECTED" ] || die "checksum entry for $ARCHIVE not found in checksums.txt"
ACTUAL=$(sha256_file "$TMPDIR/$ARCHIVE")
[ "$EXPECTED" = "$ACTUAL" ] || die "checksum mismatch for $ARCHIVE (expected $EXPECTED, got $ACTUAL)"

tar -xzf "$TMPDIR/$ARCHIVE" -C "$TMPDIR" gping

mkdir -p "$INSTALL_DIR"
TMPBIN="$INSTALL_DIR/.gping.tmp.$$"
cp "$TMPDIR/gping" "$TMPBIN"
chmod 0755 "$TMPBIN"
mv -f "$TMPBIN" "$INSTALL_DIR/gping"
say "Installed $INSTALL_DIR/gping"

if [ "$NO_LINKS" != "1" ]; then
  "$INSTALL_DIR/gping" install-links --dir "$INSTALL_DIR" --force
fi

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    say ""
    say "Add $INSTALL_DIR to your PATH to run gping, ghttp, gmtr, gtcp, and gdns directly:"
    say "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac
