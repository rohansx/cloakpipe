#!/bin/sh
# CloakPipe installer. Downloads the prebuilt `cloakpipe` binary for this
# platform from the GitHub release, verifies its SHA-256 and installs it to
# ~/.local/bin. When the release has no binary for this platform it builds
# from crates.io with cargo instead. No sudo, no telemetry; it talks only to
# github.com (and whatever cargo does).
#
#   curl -fsSL https://cloakpipe.co/install.sh | sh
#
# Audit it first:
#   curl -fsSL https://cloakpipe.co/install.sh -o install.sh; less install.sh; sh install.sh
#
# Options:      --dry-run (or CLOAKPIPE_DRY_RUN=1), --help
# Environment:  CLOAKPIPE_VERSION      release to install, e.g. 0.16.0 or v0.16.0 (default: latest)
#               CLOAKPIPE_INSTALL_DIR  where the binary goes (default: $HOME/.local/bin)
set -eu

REPO=https://github.com/rohansx/cloakpipe

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required but was not found on PATH"; }
sha256() { # prints the hex digest of file $1
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

main() {
  case "${CLOAKPIPE_DRY_RUN:-0}" in 0|'') dry=0 ;; *) dry=1 ;; esac
  for arg in "$@"; do
    case "$arg" in
      --dry-run) dry=1 ;;
      -h|--help)
        say "Usage: install.sh [--dry-run] [--help]"
        say "Installs the cloakpipe binary from $REPO/releases."
        say "  --dry-run               print what would happen; download and install nothing"
        say "  CLOAKPIPE_VERSION       release to install, e.g. 0.16.0 (default: latest)"
        say "  CLOAKPIPE_INSTALL_DIR   where the binary goes (default: \$HOME/.local/bin)"
        return 0 ;;
      *) die "unknown option: $arg (try --help)" ;;
    esac
  done
  need curl
  need tar

  os=$(uname -s)
  arch=$(uname -m)
  case "$os/$arch" in
    Linux/x86_64 | Linux/amd64) target=x86_64-unknown-linux-musl ;;
    Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-musl ;;
    Darwin/arm64 | Darwin/aarch64) target=aarch64-apple-darwin ;;
    Darwin/x86_64) target=x86_64-apple-darwin ;;
    *) die "unsupported platform: $os $arch (supported: Linux and macOS on x86_64 or arm64). With Rust installed, try: cargo install --locked cloakpipe-cli" ;;
  esac

  tag=${CLOAKPIPE_VERSION:-}
  if [ -z "$tag" ]; then
    # /releases/latest redirects to /releases/tag/<tag>: no API, no jq, no rate limit.
    latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$REPO/releases/latest") ||
      die "could not look up the latest release at $REPO/releases/latest"
    tag=${latest##*/}
  fi
  tag=v${tag#v}
  case "$tag" in
    v | v[!0-9]* | *[!A-Za-z0-9.+-]*) die "not a release version: $tag" ;;
  esac

  name=cloakpipe-$tag-$target
  url=$REPO/releases/download/$tag/$name.tar.gz
  dir=${CLOAKPIPE_INSTALL_DIR:-${HOME:?HOME is not set; set CLOAKPIPE_INSTALL_DIR}/.local/bin}

  # A release asset answers 302 (to its download) when it exists, 404 when not.
  code=$(curl -sSI -o /dev/null -w '%{http_code}' "$url") || die "could not reach $url"
  case "$code" in
    200 | 302) route=binary ;;
    404) if command -v cargo >/dev/null 2>&1; then route=cargo; else route=none; fi ;;
    *) die "unexpected HTTP $code from $url" ;;
  esac
  missing="no prebuilt binary for $tag on $target"

  if [ "$dry" = 1 ]; then
    say "dry run: nothing is downloaded or installed"
    say "version:     $tag"
    say "target:      $target"
    say "tarball:     $url (HTTP $code)"
    say "checksum:    $url.sha256"
    say "install dir: $dir"
    case "$route" in
      binary) say "would:       download the tarball, verify its SHA-256, install $dir/cloakpipe" ;;
      cargo) say "would:       run 'cargo install --locked cloakpipe-cli --version ${tag#v}' ($missing)" ;;
      none) say "would:       fail ($missing, and cargo is not on PATH)" ;;
    esac
    return 0
  fi

  case "$route" in
    binary)
      command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 ||
        die "neither sha256sum nor shasum was found; refusing to install an unverified binary"
      tmp=$(mktemp -d)
      trap 'rm -rf "$tmp"' EXIT
      trap 'exit 130' HUP INT TERM
      say "Downloading $url"
      curl -fsSL -o "$tmp/$name.tar.gz" "$url" || die "download failed: $url"
      curl -fsSL -o "$tmp/sha256" "$url.sha256" ||
        die "download failed: $url.sha256 (refusing to install an unverified binary)"
      want=$(cut -d' ' -f1 "$tmp/sha256")
      got=$(sha256 "$tmp/$name.tar.gz")
      if [ -z "$got" ] || [ "$want" != "$got" ]; then
        die "checksum mismatch for $name.tar.gz (expected '$want', got '$got'); nothing was installed"
      fi
      tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
      [ -f "$tmp/$name/cloakpipe" ] || die "$name.tar.gz does not contain $name/cloakpipe"
      mkdir -p "$dir"
      # Copy beside the destination, then rename: safe over a running binary.
      cp "$tmp/$name/cloakpipe" "$dir/.cloakpipe.new"
      chmod 755 "$dir/.cloakpipe.new"
      mv -f "$dir/.cloakpipe.new" "$dir/cloakpipe"
      ;;
    cargo)
      say "There is $missing; building it from crates.io with cargo (a few minutes)."
      cargo install --locked cloakpipe-cli --version "${tag#v}"
      # cargo decides where it goes; CLOAKPIPE_INSTALL_DIR does not apply here.
      dir=${CARGO_INSTALL_ROOT:-${CARGO_HOME:-${HOME:-}/.cargo}}/bin
      ;;
    none)
      say "install.sh: there is $missing, and cargo is not on PATH. Either:" >&2
      say "  - install Rust from https://rustup.rs and run this script again, or" >&2
      say "  - use the Docker image: docker pull ghcr.io/rohansx/cloakpipe:${tag#v}" >&2
      exit 1
      ;;
  esac

  say "Installed $dir/cloakpipe"
  "$dir/cloakpipe" --version || die "$dir/cloakpipe was installed but does not run on this machine"
  case ":$PATH:" in
    *":$dir:"*) ;;
    *) say "$dir is not on your PATH. Add it with:"
       say "  export PATH=\"$dir:\$PATH\"" ;;
  esac
  say "Quick start: https://cloakpipe.co/docs/quickstart"
}

main "$@"
