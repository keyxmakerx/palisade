#!/bin/sh
# Downloads the static palisade binary for this host from a GitHub release and
# checks it against the release's SHA256SUMS before keeping it.
#
#   sh get-palisade.sh            # the latest release
#   sh get-palisade.sh v1.2.3     # a fixed release
#
# With cosign on PATH it also checks that SHA256SUMS was signed by this
# repository's release workflow; PALISADE_REQUIRE_SIGNATURE=1 refuses to go on
# without cosign. PALISADE_RELEASE_URL points at an https mirror of the release.
# BusyBox wget may not check TLS certificates: without curl or cosign it is
# refused unless PALISADE_INSECURE_OK=1.
# It installs nothing: the checked binary is left as ./palisade-ARCH.
# POSIX sh: runs under dash, busybox ash and bash.
set -eu

REPO=keyxmakerx/palisade
ISSUER=https://token.actions.githubusercontent.com
# The release workflow's certificate identity; the tag part is added below.
IDENTITY_PREFIX='^https://github\.com/keyxmakerx/palisade/\.github/workflows/rust\.yml@refs/tags/'

die() { printf 'error: %s\n' "$1" >&2; exit 1; }

version=${1:-latest}
case "$version" in
  latest)
    base="https://github.com/$REPO/releases/latest/download"
    tag_re='v[0-9][0-9A-Za-z.+-]*'
    ;;
  v[0-9]*)
    case "$version" in *[!0-9A-Za-z.+-]*) die "not a release tag: $version" ;; esac
    base="https://github.com/$REPO/releases/download/$version"
    tag_re=$(printf '%s' "$version" | sed 's/[.+]/\\&/g')
    ;;
  *) die "usage: sh get-palisade.sh [vX.Y.Z]" ;;
esac
if [ -n "${PALISADE_RELEASE_URL:-}" ]; then
  case "$PALISADE_RELEASE_URL" in
    https://*) ;;
    *) die "PALISADE_RELEASE_URL must start with https://" ;;
  esac
  case "$PALISADE_RELEASE_URL" in
    *[!0-9A-Za-z.:/_~%+-]*) die "PALISADE_RELEASE_URL has characters a URL here does not need" ;;
  esac
  base=${PALISADE_RELEASE_URL%/}
fi
identity="${IDENTITY_PREFIX}${tag_re}\$"

arch=$(uname -m)
case "$arch" in
  x86_64|aarch64|armv7l) ;;
  *) die "there is no palisade binary for $arch (x86_64, aarch64 and armv7l only)" ;;
esac
name="palisade-$arch"

if command -v curl >/dev/null 2>&1; then dl=curl
elif command -v wget >/dev/null 2>&1; then
  case "$(wget --help 2>&1 || true)" in
    *BusyBox*) dl=busybox-wget ;;
    *) dl=wget ;;
  esac
else die "needs curl or wget (on Alpine wget is built in, or: apk add curl)"
fi
# BusyBox wget may not check TLS certificates; then only a signature makes the download trustworthy.
if [ "$dl" = busybox-wget ] && ! command -v cosign >/dev/null 2>&1; then
  if [ "${PALISADE_INSECURE_OK:-0}" = 1 ]; then
    printf 'warning: PALISADE_INSECURE_OK=1: using busybox wget, which may not check TLS certificates, without cosign\n' >&2
  else
    die "only busybox wget is here, and some builds of it do not check TLS certificates; install curl (apk add curl) or cosign, or set PALISADE_INSECURE_OK=1 to accept that risk; nothing was downloaded"
  fi
fi

fetch() { # fetch URL FILE
  case "$dl" in
    curl) curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$2" "$1" || die "could not download $1" ;;
    wget) wget -q --https-only -O "$2" "$1" || die "could not download $1" ;;
    *) wget -q -O "$2" "$1" || die "could not download $1" ;;
  esac
}

sha256_of() { # prints the lowercase hex SHA-256 of FILE
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1  # GNU coreutils and busybox
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{ print $NF }'
  else
    die "needs sha256sum, shasum or openssl to check the download"
  fi
}

is_sha256() {
  [ "${#1}" -eq 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
if command -v cosign >/dev/null 2>&1; then
  fetch "$base/SHA256SUMS.sigstore.json" "$tmp/SHA256SUMS.sigstore.json"
  if ! cosign verify-blob --bundle "$tmp/SHA256SUMS.sigstore.json" \
    --certificate-identity-regexp "$identity" \
    --certificate-oidc-issuer "$ISSUER" "$tmp/SHA256SUMS" >"$tmp/cosign.log" 2>&1; then
    cat "$tmp/cosign.log" >&2
    die "the signature on SHA256SUMS does not check out (this needs cosign 3 or later); nothing was kept"
  fi
  signature="verified with cosign"
elif [ "${PALISADE_REQUIRE_SIGNATURE:-0}" = 1 ]; then
  die "PALISADE_REQUIRE_SIGNATURE=1 but cosign is not installed; nothing was downloaded"
else
  signature=""
fi

want=$(awk -v n="$name" '$2 == n || $2 == "*" n { print $1; c++ } END { if (c != 1) exit 1 }' "$tmp/SHA256SUMS") \
  || die "SHA256SUMS has no single line for $name"
is_sha256 "$want" || die "SHA256SUMS holds no valid SHA-256 for $name"

fetch "$base/$name" "$tmp/$name"
got=$(sha256_of "$tmp/$name" | tr 'A-F' 'a-f')
is_sha256 "$got" || die "could not compute the SHA-256 of $name"
[ "$got" = "$want" ] || die "$name does not match SHA256SUMS (got $got, want $want); the download was deleted"

chmod 0755 "$tmp/$name"
mv -f "$tmp/$name" "./$name"
printf '%s: SHA-256 matches SHA256SUMS of the %s release\n' "$name" "$version"
if [ -n "$signature" ]; then
  printf 'SHA256SUMS: signature %s\n' "$signature"
else
  printf 'note: cosign is not installed, so only the checksum was checked; to check where it was built: gh attestation verify %s --repo %s\n' "$name" "$REPO"
fi
printf 'Install it: sudo install -m 0755 %s /usr/local/bin/palisade\n' "$name"
