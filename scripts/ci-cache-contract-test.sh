#!/usr/bin/env bash
# shellcheck disable=SC2016 # Contract assertions intentionally match literal workflow expressions.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
workflow="$root/.github/workflows/release.yml"

# A public repository: every job runs on GitHub-hosted runners, none on self-hosted ones.
if grep -rFq 'self-hosted' "$root/.github/workflows"; then
  echo "self-hosted runners are not allowed in this public repository" >&2
  exit 1
fi

# PRs and tags run Linux quality on GitHub-hosted Ubuntu.
job_definition() {
  awk -v job="$1" '$0 == "  " job ":" { in_job = 1; next }
    in_job && /^  [^ ]/ { exit }
    in_job { print }' "$workflow"
}

pr_quality="$(job_definition linux-pr)"
grep -Fxq "    if: github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository" <<< "$pr_quality"
grep -Fxq '    runs-on: ubuntu-24.04' <<< "$pr_quality"
grep -Fxq '          toolchain: ${{ env.RUST_RELEASE_TOOLCHAIN }}' <<< "$pr_quality"
grep -Fxq '          scripts/ci-cache-contract-test.sh' <<< "$pr_quality"
grep -Fxq '          cargo clippy --all-targets --locked' <<< "$pr_quality"
grep -Fxq '          cargo test --locked' <<< "$pr_quality"
for release_job in linux linux-dist macos windows; do
  grep -Fxq "    if: github.event_name == 'push'" <<< "$(job_definition "$release_job")"
done
# Local tags must not enter the staging -> production image chain.
grep -Fxq '    tags: ["scrcpy-bridge-v*", "scrcpy-bridge-local-v*"]' "$workflow"
grep -Fxq "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/scrcpy-bridge-v')" <<< "$(job_definition staging)"
local_job="$(job_definition local-release)"
grep -Fxq "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/scrcpy-bridge-local-v')" <<< "$local_job"
grep -Fxq '    needs: [linux-dist, macos, windows]' <<< "$local_job"
grep -Fxq '    environment: production' <<< "$local_job"
grep -Fq 'scripts/publish-local.sh' <<< "$local_job"
grep -Fq -- '--verify-tag --latest=false' "$root/scripts/publish-local.sh"
if grep -Eq 'secrets\.|packages:|OCIR|docker/|dispatches' <<< "$local_job"; then
  echo "Unexpected cloud dependency in local release" >&2
  exit 1
fi
production="$(job_definition production)"
grep -Fxq '    needs: staging' <<< "$production"
test "$(grep -c '^    if:' <<< "$production" || true)" = 0
for hosted_job in linux linux-dist staging production; do
  grep -Fxq '    runs-on: ubuntu-24.04' <<< "$(job_definition "$hosted_job")"
done
grep -Fq 'needs: [linux-dist, macos, windows]' "$workflow"
grep -Fq 'cross build --target "$target" --profile dist --locked' "$workflow"
if grep -Fq 'if (( ${#pids[@]} == 2 ))' "$workflow"; then
  echo "parallel cross is forbidden: it hung 0.1.38 with Compile requests=0" >&2
  exit 1
fi
grep -Fq 'runs-on: macos-15' "$workflow"
grep -Fq 'runs-on: windows-2022' "$workflow"
