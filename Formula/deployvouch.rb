class Deployvouch < Formula
  desc "Checks that a deploy really happened, gates Terraform plans, signs a receipt"
  homepage "https://deployvouch.com"
  version "0.2.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/dlasisi7/deployvouch/releases/download/v0.2.1/deployvouch_darwin_arm64.tar.gz"
      sha256 "69cdd1cdb3c6a9475d7803b3b209b643601df22b1d01665d7011e82bb4ccdbc9"
    end
    on_intel do
      url "https://github.com/dlasisi7/deployvouch/releases/download/v0.2.1/deployvouch_darwin_amd64.tar.gz"
      sha256 "b8d4a492dd145ce26c454f4553c056f24f7c1d37f9de5f68870d30b99d1e1d15"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/dlasisi7/deployvouch/releases/download/v0.2.1/deployvouch_linux_arm64.tar.gz"
      sha256 "681aecace5280a7e99eb8221fbe2ab5e1e6897a24620113432073141df7afae5"
    end
    on_intel do
      url "https://github.com/dlasisi7/deployvouch/releases/download/v0.2.1/deployvouch_linux_amd64.tar.gz"
      sha256 "f4e72b3b7898569905f8c479980def280a7945e24e9141d97f88e8ca90ae19d3"
    end
  end

  def install
    bin.install "deployvouch"
  end

  test do
    assert_match "deployvouch", shell_output("#{bin}/deployvouch version")
  end
end
