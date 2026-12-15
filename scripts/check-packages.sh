#!/usr/bin/env bash
# Inspect the bytes about to ship. Keep Docker's socket outside the scanner.
set -euo pipefail
scanner=ghcr.io/aquasecurity/trivy@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c
work=$(mktemp -d "${RUNNER_TEMP:?}/packages.XXXXXXXX")
mkdir -p "$RUNNER_TEMP/trivy-cache"
case "$1" in
  image)
    docker save -o "$work/image.tar" "$2"
    command=(image --exit-on-eol 1 --input /input/image.tar)
    ;;
  archives)
    for os in linux darwin windows; do
      for arch in amd64 arm64; do
        name="deployvouch_${os}_$arch"
        out="$work/$os-$arch"
        mkdir "$out"
        if [[ $os == windows ]]; then
          unzip -q "$2/$name.zip" dv.exe deployvouch.exe -d "$out"
        else
          tar -xzf "$2/$name.tar.gz" -C "$out" dv deployvouch
        fi
      done
    done
    command=(rootfs /input)
    ;;
  *) echo 'Expected image <tag> or archives <dist directory>' >&2; exit 2 ;;
esac
report="$work.json"
docker run --rm --read-only --user "$(id -u):$(id -g)" --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=512m -e HOME=/tmp \
  -v "$RUNNER_TEMP/trivy-cache:/cache" -v "$work:/input:ro" "$scanner" \
  "${command[@]}" --cache-dir /cache --scanners vuln --ignorefile "" --no-progress \
  --list-all-pkgs --format json > "$report"
jq -r '.Results[] | .Target as $name | "\($name) · \(.Packages|length) packages",
  (.Vulnerabilities[]? | [$name, .PkgName, .VulnerabilityID, .Severity, .FixedVersion] | @tsv)' "$report"

# Empty or partial reports must fail even when there are no reported CVEs.
jq -e --arg kind "$1" '
  [.Results[] | select(.Type == "gobinary" and any(.Packages[]?; .Name == "stdlib")) | .Target] as $seen |
  (if $kind == "image" then
    any(.Results[]; .Class == "os-pkgs" and (.Packages | length) > 0) and
    ($seen | sort) == ["usr/local/bin/deployvouch","usr/local/bin/kubectl"]
  else
    ($seen | sort) == ([("linux","darwin","windows") as $os | ("amd64","arm64") as $arch |
      ("dv","deployvouch") as $bin | "\($os)-\($arch)/\($bin)" + (if $os == "windows" then ".exe" else "" end)] | sort)
  end) and all(.Results[]; (.Vulnerabilities | length) == 0)
' "$report" > /dev/null
