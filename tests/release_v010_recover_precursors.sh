#!/usr/bin/env bash
set -euo pipefail
test "$GITHUB_REPOSITORY" = hctty27/ai-commander
test "$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)" = f7c87d15f7a38c9751c14072fff0db469e11962e
gh api "repos/$GITHUB_REPOSITORY/actions/runs/52068519086" | jq -e '.head_sha=="42bd880f6241d7790408b8f74b8142ae129ad4e8" and .status=="completed" and .conclusion=="failure" and .path==".github/workflows/release-v0.1.0-package-proof.yml"'
gh api "repos/$GITHUB_REPOSITORY/actions/runs/52068519086/jobs?filter=latest&per_page=100" | jq -e '([.jobs[]|{id,name,status,conclusion}]|sort_by(.id))==[{"id":160997684875,"name":"gate","status":"completed","conclusion":"success"},{"id":160997739274,"name":"linux","status":"completed","conclusion":"success"},{"id":160997739280,"name":"windows","status":"completed","conclusion":"success"},{"id":160998854537,"name":"legacy","status":"completed","conclusion":"success"},{"id":160999316793,"name":"independent-manifest","status":"completed","conclusion":"failure"}]'
gh api "repos/$GITHUB_REPOSITORY/actions/jobs/160999316793" | jq -e '[.steps[]|select(.conclusion=="failure")|.name]==["Independent strict archive/member hashes and release manifest (no tag or release)"]'
# GitHub CLI intentionally refuses escape-bearing output. Download to a private
# file with HTTPS-only redirects; curl does not forward Authorization to a new host.
(umask 077
 curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --max-time 90 -H "Authorization: Bearer $GH_TOKEN" \
    -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/$GITHUB_REPOSITORY/actions/jobs/160999316793/logs" \
    -o "$RUNNER_TEMP/original-manifest.log"
 python3 - <<'PY'
import os,pathlib,re
path=pathlib.Path(os.environ["RUNNER_TEMP"])/"original-manifest.log"
try:
    assert 0<path.stat().st_size<=20*1024*1024
    raw=path.read_bytes().decode("utf-8",errors="replace")
    sanitized=re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)","",raw)
    sanitized=re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]","",sanitized)
    sanitized=re.sub(r"[\x00-\x09\x0b-\x1f\x7f]","",sanitized)
    assert re.search(r'File "<stdin>", line 18(?:, in <module>)?',sanitized)
    assert "AssertionError" in sanitized
finally:
    path.unlink(missing_ok=True)
PY
)
echo 'PASS original exact four substantive jobs; original independent manifest only line-18 comparison failed'
gh api "repos/$GITHUB_REPOSITORY/actions/runs/52068519086/artifacts?per_page=100" > "$RUNNER_TEMP/precursors.json"
for spec in \
  '17960065852 v010-linux-packages-proof 12990339 dbe619029e01f4851400c04e032ddb7598024bcde92ee0f37870c122b2681a02 linux' \
  '17959745932 v010-windows-package-proof 4115953 88232ce70e1cd427e1cb6ee2368314b1ba4918c93b1ce841a4fda1a555ce9df2 windows'; do
  read -r id name length digest platform <<< "$spec"
  jq -e --argjson id "$id" --arg name "$name" --argjson length "$length" --arg digest "sha256:$digest" '[.artifacts[]|select(.id==$id)]|length==1 and all(.[];.name==$name and .size_in_bytes==$length and .digest==$digest and .expired==false and .workflow_run.id==52068519086 and .workflow_run.head_sha=="42bd880f6241d7790408b8f74b8142ae129ad4e8")' "$RUNNER_TEMP/precursors.json"
  (umask 077; curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" "https://api.github.com/repos/$GITHUB_REPOSITORY/actions/artifacts/$id/zip" -o "$RUNNER_TEMP/$platform.zip")
  test "$(stat -c %s "$RUNNER_TEMP/$platform.zip")" = "$length"
  printf '%s  %s\n' "$digest" "$RUNNER_TEMP/$platform.zip" | sha256sum -c -
done
mkdir deliver
python3 - <<'PY'
import os,pathlib,zipfile
specs={'linux':{'ai-commander-v0.1.0-linux-x86_64-agent.tar.gz','ai-commander-v0.1.0-linux-x86_64-server.tar.gz'},'windows':{'ai-commander-v0.1.0-windows-x64-agent.zip'}}
for platform,names in specs.items():
    with zipfile.ZipFile(pathlib.Path(os.environ['RUNNER_TEMP'])/(platform+'.zip')) as z:
        entries=z.infolist()
        assert len(entries)==len(names) and {x.filename for x in entries}==names and all(not x.is_dir() and 0<x.file_size<=100*1024*1024 for x in entries)
        for n in names: pathlib.Path('deliver',n).write_bytes(z.read(n))
PY
