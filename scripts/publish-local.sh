#!/usr/bin/env bash
set -euo pipefail

assets="${1:?expected the merged dist-assets directory}"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
test "$GITHUB_REF" = "refs/tags/scrcpy-bridge-local-v$version"
tag=${GITHUB_REF#refs/tags/}

# Restrict the upload to the complete, verified archive set. Linux builds
# also contain a sibling docker-binaries directory for the image pipeline.
scripts/verify-release-assets.sh "$assets"
shopt -s nullglob
files=("$assets"/*.tar.gz "$assets"/*.zip)
test "${#files[@]}" -eq 7
for file in "${files[@]}"; do
  files+=("$file.sha256")
done

test "$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$tag" -q .object.sha)" = "$GITHUB_SHA"
gh release create "$tag" "${files[@]}" --repo "$GITHUB_REPOSITORY" \
  --verify-tag --latest=false --title "scrcpy-bridge local v$version" \
  --notes "Standalone device binaries from $GITHUB_SHA with SHA-256 checksums. Cloud images are unchanged."
