#!/usr/bin/env bash
set -euo pipefail
test "$GITHUB_REPOSITORY" = hctty27/ai-commander
test "$GITHUB_REF" = refs/heads/test/release-v0.1.0-draft-once
test "$(git rev-parse HEAD^)" = "$SOURCE"
test "$(git rev-parse "$SOURCE^{tree}")" = "$SOURCE_TREE"
test "$(git diff --name-only HEAD^ HEAD | sort | paste -sd ' ')" = ".github/workflows/release-v0.1.0-draft-only.yml docs/formal-v0.1.0-draft-notes.md tests/release_v010_draft_gate.sh tests/release_v010_draft_verify.py"
[[ "$STAMP_RUN" =~ ^[0-9]+$ && "$ARTIFACT_ID" =~ ^[0-9]+$ && "$ARTIFACT_LENGTH" =~ ^[0-9]+$ && "$ARTIFACT_SHA" =~ ^[0-9a-f]{64}$ && "$MANIFEST_SHA" =~ ^[0-9a-f]{64}$ ]]
test "$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)" = "$SOURCE"
gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$TAG" | jq -e --arg ref "refs/tags/$TAG" 'all(.[]; .ref!=$ref)'
gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" | jq -se --arg tag "$TAG" 'add // [] | all(.[]; .tag_name!=$tag)'
gh api "repos/$GITHUB_REPOSITORY/actions/runs/$GENERIC_RUN" | jq -e --arg sha "$SOURCE" '.head_sha==$sha and .status=="completed" and .conclusion=="success" and .path==".github/workflows/ci.yml"'
gh api "repos/$GITHUB_REPOSITORY/actions/runs/$PACKAGE_RUN" | jq -e --arg sha "$PACKAGE_HEAD" '.head_sha==$sha and .status=="completed" and .conclusion=="failure" and .path==".github/workflows/release-v0.1.0-package-proof.yml"'
gh api "repos/$GITHUB_REPOSITORY/actions/runs/$PACKAGE_RUN/jobs?filter=latest&per_page=100" | jq -e '([.jobs[]|{id,name,status,conclusion}]|sort_by(.id))==[{"id":160997684875,"name":"gate","status":"completed","conclusion":"success"},{"id":160997739274,"name":"linux","status":"completed","conclusion":"success"},{"id":160997739280,"name":"windows","status":"completed","conclusion":"success"},{"id":160998854537,"name":"legacy","status":"completed","conclusion":"success"},{"id":160999316793,"name":"independent-manifest","status":"completed","conclusion":"failure"}]'
gh api "repos/$GITHUB_REPOSITORY/actions/runs/$STAMP_RUN" | jq -e --arg sha "$STAMP_HEAD" '.head_sha==$sha and .status=="completed" and .conclusion=="success" and .path==".github/workflows/release-v0.1.0-manifest-stamp-recovery.yml"'
gh api "repos/$GITHUB_REPOSITORY/actions/runs/$STAMP_RUN/jobs?filter=latest&per_page=100" | jq -e '([.jobs[].name]|sort)==["linux","manifest","windows"] and all(.jobs[]; .status=="completed" and .conclusion=="success")'
gh api "repos/$GITHUB_REPOSITORY/actions/runs/$STAMP_RUN/artifacts?per_page=100" | jq -e --argjson id "$ARTIFACT_ID" --argjson run "$STAMP_RUN" --argjson length "$ARTIFACT_LENGTH" --arg sha "sha256:$ARTIFACT_SHA" --arg head "$STAMP_HEAD" '[.artifacts[]|select(.name=="v010-verified-release-package-proof")] | length==1 and all(.[]; .id==$id and .workflow_run.id==$run and .workflow_run.head_sha==$head and .expired==false and .size_in_bytes==$length and .digest==$sha)'
# The artifact is binary: never route it through gh CLI terminal-output checking.
(umask 077
 curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
   --max-time 120 -H "Authorization: Bearer $GH_TOKEN" \
   -H "Accept: application/vnd.github+json" \
   "https://api.github.com/repos/$GITHUB_REPOSITORY/actions/artifacts/$ARTIFACT_ID/zip" \
   -o "$RUNNER_TEMP/v010-exact-artifact.zip"
)
test "$(stat -c %s "$RUNNER_TEMP/v010-exact-artifact.zip")" = "$ARTIFACT_LENGTH"
printf '%s  %s\n' "$ARTIFACT_SHA" "$RUNNER_TEMP/v010-exact-artifact.zip" | sha256sum -c -
mkdir deliver
python3 - <<'PY'
import os, pathlib, zipfile
names={"ai-commander-v0.1.0-linux-x86_64-agent.tar.gz","ai-commander-v0.1.0-linux-x86_64-server.tar.gz","ai-commander-v0.1.0-windows-x64-agent.zip","release-manifest.json","SHA256SUMS"}
with zipfile.ZipFile(pathlib.Path(os.environ["RUNNER_TEMP"])/"v010-exact-artifact.zip") as z:
    entries=z.infolist()
    assert len(entries)==len(names) and {x.filename for x in entries}==names and all(not x.is_dir() and 0<x.file_size<=100*1024*1024 for x in entries)
    for name in names:
        pathlib.Path("deliver",name).write_bytes(z.read(name))
PY
printf '%s  %s\n' "$MANIFEST_SHA" deliver/release-manifest.json | sha256sum -c -
FINAL_RUN="$STAMP_RUN" python3 -u tests/release_v010_draft_verify.py
