#!/bin/sh
# Installs the deployvouch binary from the latest GitHub release.
#   curl -fsSL https://deployvouch.com/install.sh | sh
# Set DEPLOYVOUCH_VERSION (for example 0.7.0) to pin a version, and DEPLOYVOUCH_INSTALL_DIR to
# choose where it goes.
set -eu

repo="dlasisi7/deployvouch"

fail() {
	echo "deployvouch install: $*" >&2
	exit 1
}

need() {
	command -v "$1" > /dev/null 2>&1 || fail "this needs $1"
}

need curl
need tar
need uname

case "$(uname -s)" in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) fail "this script covers Linux and macOS. On Windows, download the zip from https://github.com/$repo/releases/latest" ;;
esac
case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) fail "no release build for $(uname -m)" ;;
esac

version="${DEPLOYVOUCH_VERSION:-}"
if [ -z "$version" ]; then
	# The latest release page redirects to its tag.
	url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") || fail "could not find the latest release"
	version="${url##*/v}"
fi
version="${version#v}"
case "$version" in
	*[!0-9.]* | "") fail "unexpected version '$version'" ;;
esac

if command -v sha256sum > /dev/null 2>&1; then
	sum() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum > /dev/null 2>&1; then
	sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
	fail "this needs sha256sum or shasum to check the download"
fi

archive="deployvouch_${os}_${arch}.tar.gz"
base="https://github.com/$repo/releases/download/v$version"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading deployvouch $version for $os/$arch"
curl -fsSL -o "$tmp/$archive" "$base/$archive" || fail "could not download $base/$archive"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt" || fail "could not download the checksums"

want=$(grep " $archive\$" "$tmp/checksums.txt" | cut -d' ' -f1)
[ -n "$want" ] || fail "$archive is not in checksums.txt"
[ "$(sum "$tmp/$archive")" = "$want" ] || fail "the download does not match its checksum, so it was not installed"

tar -xzf "$tmp/$archive" -C "$tmp" deployvouch

dir="${DEPLOYVOUCH_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
	if [ -w /usr/local/bin ]; then
		dir=/usr/local/bin
	else
		dir="$HOME/.local/bin"
	fi
fi
mkdir -p "$dir"
mv "$tmp/deployvouch" "$dir/deployvouch"
chmod 755 "$dir/deployvouch"
ln -sf deployvouch "$dir/dv"

echo "Installed $("$dir/deployvouch" version) to $dir/deployvouch (also as dv)"
case ":$PATH:" in
	*":$dir:"*) ;;
	*) echo "Add $dir to your PATH to run it by name." ;;
esac
