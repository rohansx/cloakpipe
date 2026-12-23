#!/bin/sh
# Tests install.sh offline: a fake `uname`, `curl` and `cargo` come first on
# PATH, HOME is a temp directory, and the "release" is files in a temp directory.
#
#   sh tools/test_install.sh        (SH=dash sh tools/test_install.sh picks the shell under test)
set -eu

script=$(cd "$(dirname "$0")/.." && pwd)/install.sh
sh=$(command -v "${SH:-sh}")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin" "$t/nocargo" "$t/tools" "$t/home" "$t/dist"
fails=0
fail() { echo "FAIL $*"; fails=$((fails + 1)); }

fake() { printf '#!/bin/sh\n%s\n' "$2" >"$t/bin/$1" && chmod 755 "$t/bin/$1"; }
fake uname 'case "$1" in -s) echo "$FAKE_OS" ;; -m) echo "$FAKE_ARCH" ;; esac'
fake cargo 'echo "fake cargo $*"
mkdir -p "$CARGO_HOME/bin"
printf "#!/bin/sh\necho cloakpipe built-by-cargo\n" >"$CARGO_HOME/bin/cloakpipe"
chmod 755 "$CARGO_HOME/bin/cloakpipe"'
# HEAD requests print $FAKE_CODE (or the "latest" redirect); downloads copy from $FAKE_DIST.
fake curl 'out= head=0 prev= url=
for a in "$@"; do
  case "$prev" in -o) out=$a ;; esac
  case "$a" in -*I*) head=1 ;; esac
  prev=$a url=$a
done
echo "$head $url" >>"$FAKE_LOG"
case "$url" in
  */releases/latest) printf %s "https://github.com/rohansx/cloakpipe/releases/tag/v9.9.9" ;;
  *) if [ "$head" = 1 ]; then printf %s "$FAKE_CODE"; else cp "$FAKE_DIST/${url##*/}" "$out"; fi ;;
esac'
# A PATH without cargo: the fakes minus cargo, plus the few real tools needed.
cp "$t/bin/uname" "$t/bin/curl" "$t/nocargo/"
for tool in mktemp rm tar cut; do ln -s "$(command -v "$tool")" "$t/tools/$tool"; done

# A fake release v0.16.0 for Linux x86_64 whose "binary" prints a version.
rel=cloakpipe-v0.16.0-x86_64-unknown-linux-musl
mkdir "$t/dist/$rel"
printf '#!/bin/sh\necho "cloakpipe 0.16.0"\n' >"$t/dist/$rel/cloakpipe"
chmod 755 "$t/dist/$rel/cloakpipe"
(
  cd "$t/dist" && tar -czf "$rel.tar.gz" "$rel"
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$rel.tar.gz"; else shasum -a 256 "$rel.tar.gz"; fi >"$rel.tar.gz.sha256"
)

# run OS ARCH HTTP_CODE [args...]: runs install.sh; output in $out, status in $rc.
# Set VERSION, DIR, DRY or TEST_PATH first to change one run; they reset after it.
run() {
  os=$1 arch=$2 code=$3
  shift 3
  rc=0
  out=$(HOME="$t/home" CARGO_HOME="$t/home/.cargo" CARGO_INSTALL_ROOT='' PATH="${TEST_PATH:-$t/bin:$PATH}" \
    FAKE_OS="$os" FAKE_ARCH="$arch" FAKE_CODE="$code" FAKE_DIST="$t/dist" FAKE_LOG="$t/curl.log" \
    CLOAKPIPE_VERSION="${VERSION-0.16.0}" CLOAKPIPE_INSTALL_DIR="${DIR-}" CLOAKPIPE_DRY_RUN="${DRY-0}" \
    "$sh" "$script" "$@" 2>&1) || rc=$?
  unset VERSION DIR DRY TEST_PATH
}
# check NAME STATUS TEXT...: the last run exited with STATUS and printed every TEXT.
check() {
  label=$1 want_rc=$2
  shift 2
  ok=1
  [ "$rc" = "$want_rc" ] || ok=0
  for text in "$@"; do
    case "$out" in *"$text"*) ;; *) ok=0 ;; esac
  done
  if [ "$ok" = 1 ]; then echo "ok   $label"; else
    fail "$label (status $rc, wanted $want_rc with: $*)"
    printf '%s\n' "$out" | sed 's/^/     | /'
  fi
}

base=https://github.com/rohansx/cloakpipe/releases/download/v0.16.0
while read -r os arch target; do
  run "$os" "$arch" 302 --dry-run
  check "dry run: $os $arch -> $target" 0 "version:     v0.16.0" "target:      $target" \
    "tarball:     $base/cloakpipe-v0.16.0-$target.tar.gz (HTTP 302)" \
    "checksum:    $base/cloakpipe-v0.16.0-$target.tar.gz.sha256" \
    "install dir: $t/home/.local/bin" "would:       download the tarball"
done <<EOF
Linux x86_64 x86_64-unknown-linux-musl
Linux aarch64 aarch64-unknown-linux-musl
Darwin arm64 aarch64-apple-darwin
Darwin x86_64 x86_64-apple-darwin
EOF

VERSION=v0.16.0
run Linux x86_64 302 --dry-run
check "a leading v in CLOAKPIPE_VERSION is accepted" 0 "version:     v0.16.0" "$base/$rel.tar.gz"
VERSION=''
run Linux x86_64 302 --dry-run
check "the latest version comes from the /releases/latest redirect" 0 "version:     v9.9.9"
VERSION='1.0;rm'
run Linux x86_64 302 --dry-run
check "a malformed version is refused" 1 "not a release version"
DRY=1
run Linux x86_64 302
check "CLOAKPIPE_DRY_RUN=1 is a dry run" 0 "dry run: nothing is downloaded"
run Linux x86_64 404 --dry-run
check "dry run, no binary, cargo present: would use cargo" 0 "(HTTP 404)" \
  "would:       run 'cargo install --locked cloakpipe-cli --version 0.16.0'" "no prebuilt binary for v0.16.0"
TEST_PATH="$t/nocargo:$t/tools"
run Linux x86_64 404 --dry-run
check "dry run, no binary, no cargo: would fail" 0 "would:       fail" "cargo is not on PATH"
[ -z "$(ls -A "$t/home")" ] || fail "a dry run wrote to HOME"
! grep -q '^0 ' "$t/curl.log" || fail "a dry run downloaded something"

run FreeBSD amd64 302 --dry-run
check "an unsupported OS fails" 1 "unsupported platform: FreeBSD amd64"
run Linux riscv64 302
check "an unsupported architecture fails" 1 "unsupported platform: Linux riscv64"
run Linux x86_64 302 --help
check "--help" 0 "Usage: install.sh" "CLOAKPIPE_INSTALL_DIR"
run Linux x86_64 302 --frobnicate
check "an unknown option fails" 1 "unknown option: --frobnicate"
run Linux x86_64 500 --dry-run
check "an unexpected HTTP status fails" 1 "unexpected HTTP 500"

DIR="$t/inst"
run Linux x86_64 302
check "install: the verified binary lands in CLOAKPIPE_INSTALL_DIR" 0 "Installed $t/inst/cloakpipe" \
  "cloakpipe 0.16.0" "export PATH=\"$t/inst:\$PATH\"" "https://cloakpipe.co/docs/quickstart"
[ -x "$t/inst/cloakpipe" ] || fail "$t/inst/cloakpipe is missing"
[ -z "$(ls -A "$t/home")" ] || fail "an install with CLOAKPIPE_INSTALL_DIR wrote to HOME"
run Linux x86_64 302
check "install: the default directory is HOME/.local/bin" 0 "Installed $t/home/.local/bin/cloakpipe"

echo "0000000000000000000000000000000000000000000000000000000000000000  $rel.tar.gz" >"$t/dist/$rel.tar.gz.sha256"
DIR="$t/bad"
run Linux x86_64 302
check "a checksum mismatch is refused" 1 "checksum mismatch for $rel.tar.gz" "nothing was installed"
[ ! -e "$t/bad/cloakpipe" ] || fail "a binary was installed despite the checksum mismatch"
rm "$t/dist/$rel.tar.gz.sha256"
DIR="$t/bad"
run Linux x86_64 302
check "a missing checksum file is refused" 1 "refusing to install an unverified binary"
[ ! -e "$t/bad/cloakpipe" ] || fail "a binary was installed without a checksum"

run Linux x86_64 404
check "no binary, cargo present: cargo install, pinned" 0 "no prebuilt binary for v0.16.0 on x86_64-unknown-linux-musl" \
  "fake cargo install --locked cloakpipe-cli --version 0.16.0" "cloakpipe built-by-cargo"
TEST_PATH="$t/nocargo:$t/tools"
run Linux x86_64 404
check "no binary, no cargo: explains both options and fails" 1 "no prebuilt binary" "https://rustup.rs" "Docker image"

if [ "$fails" = 0 ]; then echo "all install.sh tests passed"; else echo "$fails test(s) failed"; exit 1; fi
