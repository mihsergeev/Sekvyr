#!/usr/bin/env bash
# Release step: is this agent version already in the registry?
#
#   ops/published_agent.sh ghcr.io/<owner>/sekvyr-agent <version> <commit>
#
# A published version never changes: clusters pin it, and its digests are
# attested. So release.yml asks here before it builds anything.
#
#   no such tag                       prints published=false: build and push
#   the same commit published it      prints published=true and the digests: an
#                                     earlier attempt pushed the images and then
#                                     failed, only the attestations are repeated
#   anything else                     fails, and nothing is pushed
#
# The output goes to GITHUB_OUTPUT. Run from the repository root.
set -euo pipefail

repository="$1" version="$2" revision="$3"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if ! skopeo inspect --raw "docker://$repository:$version" > "$work/index" 2> "$work/error"; then
  # Only a missing tag means "not published". A refused or broken request says
  # nothing about the version, and taking it for a no would overwrite one.
  if grep -qi 'manifest unknown' "$work/error"; then
    echo "published=false"
    exit 0
  fi
  cat "$work/error" >&2
  exit 1
fi

index="sha256:$(sha256sum < "$work/index" | cut -d' ' -f1)"
echo "$repository:$version is already published as $index" >&2
output="published=true
repository=$repository
index=$index"
for arch in amd64 arm64; do
  digest=$(jq -er --arg arch "$arch" '
    [.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch) | .digest] |
    if length == 1 then .[0] else error("expected one image per platform") end' "$work/index")
  if ! skopeo inspect --config "docker://$repository@$digest" | jq -e --arg version "$version" --arg revision "$revision" '
    .config.Labels["org.opencontainers.image.version"] == $version and
    .config.Labels["org.opencontainers.image.revision"] == $revision' > /dev/null; then
    echo "It was built from another commit. A published version is never replaced: raise agent/VERSION and sign the agent again." >&2
    exit 1
  fi
  container=$(docker create --platform "linux/$arch" "$repository@$digest")
  docker cp "$container:/usr/local/bin/sekvyr" "$work/agent-$arch" > /dev/null
  docker rm "$container" > /dev/null
  jq -e --arg arch "$arch" --arg version "$version" --arg hash "$(sha256sum < "$work/agent-$arch" | cut -d' ' -f1)" \
    '.version == $version and .files[$arch].sha256 == $hash' agent/manifest.json > /dev/null || {
    echo "The published $arch image does not hold the signed agent." >&2
    exit 1
  }
  output="$output
$arch=$digest"
done
echo "The same commit published it: only the attestations are repeated." >&2
printf '%s\n' "$output"
