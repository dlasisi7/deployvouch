#!/bin/sh
# Prints the Homebrew formula for a release. The release workflow pushes it to dlasisi7/homebrew-tap.
#   scripts/homebrew-formula.sh 0.2.1 dist/checksums.txt
set -eu
version="$1"
sums="$2"
base="https://github.com/dlasisi7/deployvouch/releases/download/v$version"
sum() {
  s="$(awk -v f="deployvouch_$1.tar.gz" '$2 == f { print $1 }' "$sums")"
  [ -n "$s" ] || { echo "no checksum for $1 in $sums" >&2; exit 1; }
  echo "$s"
}
mac_arm="$(sum darwin_arm64)"
mac_intel="$(sum darwin_amd64)"
linux_arm="$(sum linux_arm64)"
linux_intel="$(sum linux_amd64)"
cat <<RUBY
class Deployvouch < Formula
  desc "Checks that a deploy really happened, gates Terraform plans, signs a receipt"
  homepage "https://deployvouch.com"
  version "$version"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "$base/deployvouch_darwin_arm64.tar.gz"
      sha256 "$mac_arm"
    end
    on_intel do
      url "$base/deployvouch_darwin_amd64.tar.gz"
      sha256 "$mac_intel"
    end
  end

  on_linux do
    on_arm do
      url "$base/deployvouch_linux_arm64.tar.gz"
      sha256 "$linux_arm"
    end
    on_intel do
      url "$base/deployvouch_linux_amd64.tar.gz"
      sha256 "$linux_intel"
    end
  end

  def install
    bin.install "deployvouch", "dv"
  end

  test do
    assert_match "deployvouch", shell_output("#{bin}/deployvouch version")
    assert_match "deployvouch", shell_output("#{bin}/dv version")
  end
end
RUBY
