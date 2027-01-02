#!/usr/bin/env python3
"""Generate the signed release channel after final Agent package signing.

Historical publisher signatures identify only old upgrade bytes, including
expired manifests. New web offers still require a live signed manifest.
"""
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from release import numbers, sequence, PUBLISHER, RELEASE_ORIGIN
from installer_interrupted_recovery import linux_recovery, windows_recovery

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_DOMAIN = b"AI-COMMANDER/official-release-manifest/v1\0"
CHANNEL_DOMAIN = b"AI-COMMANDER/release-channel-index/v1\0"
SPKI = bytes.fromhex("302a300506032b6570032100")
MAX_SCRIPT = 256 * 1024
MAX_TOTAL = 64 * 1024 * 1024
LINUX_LEGACY = [
    "f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52",
    "aa66bb1028cc3cf4ee67c550f52f998422213fb68b84132ae64d9b2320b4bda9",
    "5df29d17b13633af1fce6412f0d661dfda7482d2673e3489f6fa2d2632fe7bcb",
]
WINDOWS_LEGACY = [
    ("v0.2.3", "807b4f28cd5abd3de4faaaa6999f7b455c3530c252cdfcea06a0d3cd0f097a5a", 11065856, "7e619554a26e3f704b2bd0c66d23b12f6c3ddd7b07800496f47ac0a046a4c0ee", 941056, False),
    ("v0.3.0", "0a8e856ac8ebbd36e6b1a60016abf42be1133b2ffb378eb595ce81c6226024f4", 11830784, "0d02ec7fd437e9a59c80133eea7fcc03c1e172d7f31d5fe36464afdcda71779e", 4269056, True),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin(data):
    return {"sha256": digest(data), "size": len(data)}


def openssl(*args):
    return subprocess.check_output(["openssl", *map(str, args)], stderr=subprocess.PIPE)


def verify_signature(data, signature, public, domain):
    require(len(signature) == 64 and len(public) == 32, "invalid signature/key size")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "pub").write_bytes(SPKI + public)
        (root / "data").write_bytes(domain + data)
        (root / "sig").write_bytes(signature)
        openssl("pkeyutl", "-verify", "-pubin", "-inkey", root / "pub", "-keyform", "DER",
                "-rawin", "-in", root / "data", "-sigfile", root / "sig")


def sign(data, key, domain):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "data"
        f.write_bytes(domain + data)
        return openssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", f)


def b64decode(s):
    value = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    require(base64.urlsafe_b64encode(value).rstrip(b"=").decode() == s, "invalid base64url")
    return value


def parse_release(envelope, public, version, platforms=("linux", "windows")):
    require(len(envelope) <= 32768, "manifest too large")
    signed = json.loads(envelope)
    require(set(signed) == {"payload", "signature"}, "bad envelope")
    payload = b64decode(signed["payload"])
    verify_signature(payload, b64decode(signed["signature"]), public, MANIFEST_DOMAIN)
    manifest = json.loads(payload)
    require(manifest["manifest_version"] == 1 and manifest["publisher_key_id"] == digest(public)
            and manifest["version"] == version and manifest["sequence"] == sequence(version),
            "signed release identity mismatch")
    require(0 < manifest["published_at"] < manifest["expires_at"], "bad signed release time")
    artifacts = {a["platform"]: a for a in manifest["artifacts"]}
    require(len(manifest["artifacts"]) == len(platforms) and set(artifacts) == set(platforms), "bad platforms")
    for platform, artifact in artifacts.items():
        require(artifact["arch"] == "x86_64", "bad arch")
        members = ("archive", "agent") if platform == "linux" else ("archive", "agent", "tray", "boot_helper")
        for name in members:
            p = artifact[name]
            require(set(p) == {"size", "sha256"} and type(p["size"]) is int and 0 < p["size"] <= MAX_TOTAL
                    and re.fullmatch("[a-f0-9]{64}", p["sha256"]), "bad file pin")
    return artifacts


def replace_exact(text, old, new):
    require(text.count(old) == 1, f"missing/ambiguous installer template marker: {old[:75]}")
    return text.replace(old, new)


def render_linux(version, artifact, old_hashes):
    text = (ROOT / "scripts/release-templates/install-remote-linux-v0.3.0.sh").read_text()
    text = replace_exact(text, "version=v0.3.0", f"version={version}")
    text = replace_exact(text, "archive_sha=b32b5a503386c0c11e1004a81a74f5e31106d356a44a642396e88bf5ddf20040", "archive_sha=" + artifact["archive"]["sha256"])
    text = replace_exact(text, "agent_sha=" + LINUX_LEGACY[-1], "agent_sha=" + artifact["agent"]["sha256"])
    text = text.replace("# AI Commander v0.3.0 Linux", f"# AI Commander {version} Linux").replace("exact v0.3.0 package", f"exact {version} package")
    text = replace_exact(text, "|".join(LINUX_LEGACY[:2]) + ") upgrade_needed=1;;", "|".join(old_hashes) + ") upgrade_needed=1;;")
    nr6 = next(line for line in text.splitlines() if line.lstrip().startswith("NR==6 "))
    old_check = nr6[nr6.index('($0=='):nr6.index(')))bad()')]
    parts = old_check[1:].split(" || ")
    require(len(parts) == 2 and all(h in x for h, x in zip(LINUX_LEGACY[:2], parts)), "unexpected recovery guard")
    checks = " || ".join(parts[0].replace(LINUX_LEGACY[0], h) for h in old_hashes)
    text = replace_exact(text, old_check, "(" + checks)
    if numbers(version) >= numbers("v0.3.3"):
        text = replace_exact(text, "https://github.com/hctty27/ai-commander/releases/download/$version/ai-commander-$version-linux-x86_64-agent.tar.gz",
                             f"{RELEASE_ORIGIN}/install/$version/packages/ai-commander-$version-linux-x86_64-agent.tar.gz")
        text = replace_exact(text, "relay=https://ai-commander.hcsi.cc", f"relay={RELEASE_ORIGIN}")
    if numbers(version) >= numbers("v0.3.6"):
        # Historical bootstrap bytes are immutable. Only future signed
        # channels get the order-independent preflight.
        normalizer = (ROOT / ".github/scripts/linux_receipt_preflight.sh").read_text()
        text = replace_exact(text,
                             '    # Strict canonical fresh v3 layout; never interpret shell escapes.\n    bytes=$(LC_ALL=C AIC_UID=',
                             normalizer.rstrip() + " LC_ALL=C AIC_UID=")
        text = replace_exact(text,
                             "    ' \"$receipt\") || fail 'Existing receipt could not be independently verified; no changes made.'",
                             "    ') || fail 'Existing receipt could not be independently verified; no changes made.'")
    if numbers(version) >= numbers("v0.3.4"):
        # Only new signed scripts get PATH assistance. Historical scripts are
        # copied from the existing signed index and remain byte-identical.
        profile_helper = (ROOT / ".github/scripts/linux_cli_path_profiles.sh").read_text()
        text = replace_exact(text, "report_cli_launcher() {", profile_helper + "\nreport_cli_launcher() {")
        text = replace_exact(text, """        else
            if [ "$chinese" = 1 ]; then printf '当前 PATH 未包含命令，使用："%s" update\\n' "$cli"
            else printf 'PATH does not resolve the installed AI Commander launcher; use: "%s" update\\n' "$cli"; fi
        fi""", """        else
            report_cli_path_missing "$1" "$found"
        fi""")
        text = replace_exact(text, """            if [ "$chinese" = 1 ]; then printf '%s\\n' '以后更新：ai-commander update'
            else printf '%s\\n' 'Update later: ai-commander update'; fi""",
            """            if [ "$chinese" = 1 ]; then printf '%s\\n' '查看版本：ai-commander version' '以后更新：ai-commander update'
            else printf '%s\\n' 'Version: ai-commander version' 'Update later: ai-commander update'; fi""")
        text = replace_exact(text, """            printf 'Use the verified installed executable directly: %s update\\n' "$prefix/agent" >&2""",
            """            printf '%s\\n' 'Use the verified current-account executable directly:' '"$HOME/.local/share/ai-commander/agent" version' '"$HOME/.local/share/ai-commander/agent" update' >&2""")
        text = replace_exact(text, """        printf 'Use the verified installed executable directly: "%s" update\\n' "$prefix/agent" """.rstrip(),
            """        printf '%s\\n' 'Use the verified current-account executable directly:' '"$HOME/.local/share/ai-commander/agent" version' '"$HOME/.local/share/ai-commander/agent" update'""")
        text = replace_exact(text, '        if [ "$found" = "$cli" ]; then',
                             '        if [ "$found" = "$cli" ]; then\n            configure_cli_path_profiles "$1"')
        text = replace_exact(text, "confirm_local_operation() {", """confirm_local_operation() {
    if [ "$existing" = 0 ] || [ "$upgrade_needed" = 1 ]; then
        if [ "$chinese" = 1 ]; then
            printf '%s\\n' '需要时会将命令路径追加到当前账户可安全更新的 Bash 启动配置；不覆盖其他命令。' >/dev/tty || fail 'Local terminal required.'
        else
            printf '%s\\n' 'If needed, append the CLI PATH to safe Bash startup files for this account only; existing commands are not overridden.' >/dev/tty || fail 'Local terminal required.'
        fi
    fi""")
    if numbers(version) >= numbers("v0.4.3"):
        # Future installers never interrupt an active previous runtime.
        # The installed exact executable owns the serialized local idle
        # decision. Earlier agents cannot answer this operation: require
        # an explicit local stop, never fall back to signalling the service.
        text = replace_exact(text, """    # Release the native runtime lock through its own TERM handler. Do not
    # use systemctl stop (which can force-kill on timeout) or any SIGKILL.
    if ! admin systemctl kill --signal=SIGTERM --kill-who=main ai-commander.service; then
        existing_stopped && return 0
        return 1
    fi""", """    # Stop only after the native exact same-account runtime atomically
    # acknowledges idle admission closure. The timeout applies only to
    # the local helper process, never the running service.
    idle_ack=$(timeout --foreground --signal=TERM 8s "$installed" remote --stop-if-idle --prefix "$prefix" --pid "$pid" --start-ticks "$stamp") || return 1
    [ "$idle_ack" = "Verified local runtime idle stop accepted." ] || return 1""")
        text = replace_exact(text, 'Keep pairing and permissions; gracefully restart only the verified running service.',
                             'Keep pairing and permissions; stop the verified service only when idle, then restart it after a successful upgrade.')
        text = replace_exact(text, '保留配对和权限；仅优雅停止并恢复当前已验证服务。',
                             '保留配对和权限；仅在当前已验证服务空闲时停止，更新成功后恢复。')
        old_upgrade = 'The verified service did not stop gracefully. No upgrade performed; stop it locally before retrying.'
        old_repair = 'The verified service did not stop gracefully; no pairing repair performed.'
        idle_failure = 'AI Commander is busy or safe local idle stop is unavailable. Retry after tasks finish. Older Agents require an explicit local administrator stop (systemctl stop ai-commander.service); after upgrading, start it locally if needed (systemctl start ai-commander.service). No upgrade or repair performed.'
        text = replace_exact(text, old_upgrade, idle_failure)
        text = replace_exact(text, old_repair, idle_failure)
        zh_case = f"""          '{idle_failure}')
            printf '%s\\n' 'AI Commander 正在执行任务，或当前版本不支持安全空闲停止。任务完成后重试；旧版本请先以本地管理员权限执行 systemctl stop ai-commander.service，再升级并按需执行 systemctl start ai-commander.service。未执行升级或修复。' >&2 ;;
"""
        text = replace_exact(text, "          *) printf '操作未完成：%s\\n' \"$*\" >&2 ;;",
                             zh_case + "          *) printf '操作未完成：%s\\n' \"$*\" >&2 ;;")
    if numbers(version) >= numbers("v0.5.2"):
        # Disclosure belongs to future generated installers only. Historical
        # renderer templates/bytes must remain exactly reproducible.
        text = replace_exact(text, "confirm_local_operation() {", """confirm_local_operation() {
    if [ "$chinese" = 1 ]; then
        printf '%s\n' '配对账号所有者可共享设备，成员使用当前系统账户相同的文件和命令权限（UID 0 即整机 root 权限），无需再次本机确认。' >/dev/tty || fail 'Local terminal required.'
    else
        printf '%s\n' 'The paired Cloud owner may share this device with members using the same OS account file and command permissions (UID 0 means machine-wide root access), without another local prompt.' >/dev/tty || fail 'Local terminal required.'
    fi""")
    if numbers(version) >= numbers("v0.7.1"):
        text = linux_recovery(text, replace_exact)
    # Preserve every already-published renderer snapshot (including the
    # historical fixture hashes). Only future Linux versions normalize the
    # footer for installed v0.3.8/v0.3.10 clients' exact ")\n" shape gate.
    if numbers(version) > numbers("v0.3.10"):
        text = text.rstrip("\n") + "\n"
        require(text.startswith("#!/bin/sh\n") and text.endswith(")\n") and "\0" not in text,
                "Linux installer must have the canonical legacy-compatible ending")
    return text.encode()


def add_windows_legacy_acl_migration(text):
    # Old released snapshots are read from the signed channel unchanged.
    # Only a new script may explicitly request a stopped exact-byte migration.
    text = replace_exact(text, "    PrivateFile $path 2MB\n    $stream=", """    $legacy=$script:legacyAclMigration -and $path -ceq $launch
    if($legacy){
      try{PrivateFile $path 2MB}catch{LegacyLaunchPreflight $path;$script:legacyAclNeeded=$true}
    }else{PrivateFile $path 2MB}
    $stream=""")
    text = replace_exact(text, '        if($stream.Length -gt 2MB){throw \'Installed receipt exceeds bound.\'}', """        if($stream.Length -gt 2MB){throw 'Installed receipt exceeds bound.'}
        if($legacy){
          $hash=[Security.Cryptography.SHA256]::Create()
          try{$heldHash=[BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
          $stream.Position=0
          if($script:legacyLaunchSha -and $script:legacyLaunchSha -cne $heldHash){throw 'Legacy launch changed before confirmation.'}
          $script:legacyLaunchSha=$heldHash
        }""")
    helper = r"""
# Explicit repair preflight accepts only the observed default/profile DACL.
# The native held-handle repair independently validates all file identities,
# exact digests, local receipt, private pair, lock and DACL before any write.
$script:legacyAclMigration=$false;$script:legacyAclNeeded=$false;$script:legacyLaunchSha=$null
function LegacyLaunchPreflight([string]$path){
  $item=Get-Item -LiteralPath $path -Force
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 2MB){throw 'Invalid legacy launch object.'}
  $acl=[IO.File]::GetAccessControl($path)
  $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
  if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid -or $acl.AreAccessRulesProtected -or $rules.Count -notin @(1,2,3)){throw 'Unsupported legacy launch DACL; no repair attempted.'}
  $seen=@{};$logon=$false
  foreach($rule in $rules){
    $principal=$rule.IdentityReference.Value;$mask=[int]$rule.FileSystemRights
    if($rule.AccessControlType -ne 'Allow' -or $rule.InheritanceFlags -ne 'None' -or $rule.PropagationFlags -ne 'None' -or $seen.ContainsKey($principal)){throw 'Unsupported legacy launch ACE; no repair attempted.'}
    if($principal -ceq $sid -or $principal -ceq 'S-1-5-18'){
      if($mask -ne 0x1f01ff){throw 'Unexpected legacy owner or SYSTEM access.'}
    }elseif($principal -cmatch '^S-1-5-5-[0-9]+-[0-9]+$' -and !$logon -and $mask -eq 0x1200a9){$logon=$true}
    else{throw 'Unexpected legacy launch principal or access; no repair attempted.'}
    $seen[$principal]=$true
  }
  if(!$seen.ContainsKey($sid)){throw 'Missing exact legacy owner access.'}
}
function HasExactExecutableAcl([string]$path){
  $acl=[IO.File]::GetAccessControl($path)
  $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
  return ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $sid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -ceq $sid -and $rules[0].AccessControlType -eq 'Allow' -and !$rules[0].IsInherited -and [int]$rules[0].FileSystemRights -eq 0x1301bf)
}
"""
    text = replace_exact(text, "function ReadLaunch([string]$path){", helper + "\nfunction ReadLaunch([string]$path){")
    # First select a pinned released old executable (no launch contents used
    # to select one). Never enable relaxed preflight for a current, unknown,
    # older restricted, or interrupted stopped CAS installation.
    text = replace_exact(text, " $config=ReadLaunch $launch\n $journalPath=Join-Path $prefix '.upgrade.json'\n $oldMatches=", " $journalPath=Join-Path $prefix '.upgrade.json'\n $oldMatches=")
    text = replace_exact(text, " $observedTray=ObserveTray\n", """ $script:legacyAclMigration=($old.Version -cin @('v0.3.0','v0.3.1','v0.3.2') -and $observed -ceq $old.AgentSha -and !(Test-Path -LiteralPath $journalPath) -and !$RepairStartup)
 $config=ReadLaunch $launch
 $observedTray=ObserveTray
 if($script:legacyAclMigration){
   if(!(HasExactExecutableAcl $installed) -or ($observedTray -cne 'absent' -and !(HasExactExecutableAcl $trayExe))){$script:legacyAclNeeded=$true}
 }
""")
    text = replace_exact(text, "ConfirmLocalOperation $operation\n$stage=$null", """if($script:legacyAclNeeded){Say 'The confirmed stopped upgrade will also restore exact current-account permissions on the verified old files. No pairing or local authority is changed.' '确认后，停止升级会同时恢复已校验旧文件的当前账户专用权限；不修改配对或本机授权。'}
ConfirmLocalOperation $operation
$stage=$null""")
    text = replace_exact(text, '   & $artifact upgrade --prefix $prefix --sha256 $approved.AgentSha --from-sha256 $observed', """   $legacyArgs=@()
   if($script:legacyAclMigration -and $script:legacyAclNeeded -and $operation -ceq 'UPGRADE'){
     if($script:legacyLaunchSha -cnotmatch '^[0-9a-f]{64}$'){throw 'Missing confirmed legacy launch digest.'}
     $legacyArgs=@('--repair-legacy-launch-sha256',$script:legacyLaunchSha,'--repair-legacy-pair-sha256',$pairBefore)
     if($observedTray -cne 'absent'){$legacyArgs+=@('--repair-legacy-tray-sha256',$observedTray)}
   }
   & $artifact upgrade --prefix $prefix --sha256 $approved.AgentSha --from-sha256 $observed @legacyArgs
   $script:legacyAclMigration=$false""")
    return text


def render_windows(version, artifact, source, old):
    text = (ROOT / "scripts/release-templates/install-remote-windows-v0.3.0.ps1").read_text(encoding="utf-8")
    values = {
        "Version": f"'{version}'", "Source": f"'{source}'",
        "PackageUrl": f"'https://github.com/hctty27/ai-commander/releases/download/{version}/ai-commander-{version}-windows-x64-agent.zip'",
        "ArchiveLength": str(artifact["archive"]["size"]), "ArchiveSha": f"'{artifact['archive']['sha256']}'",
        "AgentLength": str(artifact["agent"]["size"]), "AgentSha": f"'{artifact['agent']['sha256']}'",
        "TrayLength": str(artifact["tray"]["size"]), "TraySha": f"'{artifact['tray']['sha256']}'",
        "OsUserBootHelperSha": f"'{artifact['boot_helper']['sha256']}'",
    }
    for field, value in values.items():
        text, count = re.subn(rf"(?m)^    {field}=.*$", f"    {field}={value}", text)
        require(count == 1, "bad approved Windows field " + field)
    text = replace_exact(text, r"^v0\.3\.0$", "^" + version.replace(".", r"\.") + "$")
    text = text.replace("# AI Commander v0.3.0 Windows", f"# AI Commander {version} Windows")
    old_line = next(line for line in text.splitlines() if line.startswith("$old=@"))
    def row(item):
        ver, ah, al, th, tl, graceful = item
        flag = "$true" if graceful else "$false"
        return f"@{{Version='{ver}';AgentSha='{ah}';AgentLength={al};TraySha='{th}';TrayLength={tl};GracefulStop={flag}}}"
    text = replace_exact(text, old_line, "$oldReleases=@(\n " + "\n ".join(row(v) for v in old) + "\n)\n$old=$oldReleases[-1]")
    text = replace_exact(text, "@(10805760,10830336,10930688,$old.AgentLength,$approved.AgentLength)",
                         "(@(10805760,10830336,10930688,$approved.AgentLength)+@($oldReleases|ForEach-Object {$_.AgentLength}))")
    # Choose one exact known old release via native agent or the original
    # journal/old tray when the target image was already published.
    old_select = """ $config=ReadLaunch $launch
 $journalPath=Join-Path $prefix '.upgrade.json'
 $oldMatches=@($oldReleases|Where-Object {$_.AgentSha -ceq $observed})
 if($observed -ceq $approved.AgentSha){
   if(Test-Path -LiteralPath $journalPath){
     $existingJournal=ReadLaunch $journalPath
     $oldMatches=@($oldReleases|Where-Object {$_.AgentSha -ceq $existingJournal.old.sha256})
     if($oldMatches.Count -ne 1){throw 'Interrupted upgrade has no exact approved previous image.'}
   }elseif(Test-Path -LiteralPath $trayExe){
     $oldTrayItem=Get-Item -LiteralPath $trayExe -Force
     if($oldTrayItem.PSIsContainer -or ($oldTrayItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $oldTrayItem.Length -notin (@($approved.TrayLength)+@($oldReleases|ForEach-Object {$_.TrayLength}))){throw 'Existing tray is not a bounded approved ordinary file.'}
     $oldTrayHash=Digest $trayExe
     if($oldTrayHash -cne $approved.TraySha){
       $oldMatches=@($oldReleases|Where-Object {$_.TraySha -ceq $oldTrayHash})
       if($oldMatches.Count -ne 1){throw 'Existing tray is not an exact approved previous image.'}
     }
   }
 }
 if($oldMatches.Count -eq 1){$old=$oldMatches[0]}
 elseif($oldMatches.Count -gt 1 -or $observed -cne $approved.AgentSha){throw 'Existing executable is not an exact approved previous or target image; nothing changed.'}
 $observedTray=ObserveTray
"""
    text = replace_exact(text, " $observedTray=ObserveTray\n", old_select)
    text = replace_exact(text, " $config=ReadLaunch $launch\n $journalPath=Join-Path $prefix '.upgrade.json'\n if(Test-Path -LiteralPath $journalPath){",
                         " if(Test-Path -LiteralPath $journalPath){")
    text = text.replace("not an approved v0.2.3 or target image", "not an exact approved previous or target image")
    if numbers(version) >= numbers("v0.3.3"):
        text = replace_exact(text, f"https://github.com/hctty27/ai-commander/releases/download/{version}/ai-commander-{version}-windows-x64-agent.zip",
                             f"{RELEASE_ORIGIN}/install/{version}/packages/ai-commander-{version}-windows-x64-agent.zip")
        text = replace_exact(text, "https://github.com/hctty27/ai-commander/releases/download/'+$approved.Version+'/ai-commander-",
                             f"{RELEASE_ORIGIN}/install/'+$approved.Version+'/packages/ai-commander-")
        # The independent privileged startup helper also validates the plan URL.
        # Keep it pinned to the exact immutable package, not a broader host rule.
        text = replace_exact(text, r"$plan.Url -cnotmatch '^https://github\.com/hctty27/ai-commander/releases/download/v[0-9A-Za-z.+-]+/ai-commander-v[0-9A-Za-z.+-]+-windows-x64-agent\.zip$'",
                             f"$plan.Url -cne '{RELEASE_ORIGIN}/install/{version}/packages/ai-commander-{version}-windows-x64-agent.zip'")
        text = replace_exact(text, "Relay='https://ai-commander.hcsi.cc'", f"Relay='{RELEASE_ORIGIN}'")
    if numbers(version) >= numbers("v0.3.4"):
        text = add_windows_legacy_acl_migration(text)
    if numbers(version) >= numbers("v0.4.3"):
        # The legacy named tray-stop helper is NOT an idle acknowledgement.
        # Keep a single explicit local confirmation; never label this path
        # a task-safe stop or silently force unattended execution.
        text = replace_exact(text,
            """ Say 'Existing device name, local consent and authorization scope are retained. Exact compatible tray stops safely only after confirmation; no forced stop or automatic revocation.' '保留原设备名称、本机同意及授权范围。仅在确认后安全停止兼容托盘，不强制结束进程或自动撤销配对。'""",
            """ Say 'Existing device name, local consent and authorization are retained. Manual setup cannot independently verify that tasks are idle. Use tray Exit first (new tray refuses while busy). Continuing explicitly allows the compatible tray to stop and may interrupt active work; no automatic revocation.' '保留原设备名称、本机同意及授权范围。手动安装无法独立确认任务是否空闲，建议先在托盘选择退出（新版有任务时会拒绝退出）。继续即明确允许停止兼容托盘，可能中断正在执行的任务；不会自动撤销配对。'""")
        text = replace_exact(text,
            """ $answer=Read-Host (L "Continue $operation? Official signed web updates are on by default (keeps existing setting). Enter cancels [y/N]" "继续${operationZh}？默认允许官方签名网页更新（保留已有设置），回车取消 [y/N]")""",
            """ $stopWarningEn=if($operation -ceq 'INSTALL'){''}else{' Existing active tasks may be interrupted; choose y only if you accept stopping them.'}
 $stopWarningZh=if($operation -ceq 'INSTALL'){''}else{' 可能中断正在执行的任务；仅在同意停止时输入 y。'}
 $answer=Read-Host (L "Continue $operation?${stopWarningEn} Official signed web updates are on by default (keeps existing setting). Enter cancels [y/N]" "继续${operationZh}？${stopWarningZh}默认允许官方签名网页更新（保留已有设置），回车取消 [y/N]")""")
    if numbers(version) >= numbers("v0.5.1"):
        # Only new signed Windows installer versions disclose the new
        # sharing flow before the existing local confirmation.
        text = replace_exact(text, "\nConfirmLocalOperation $operation\n", """
Say 'The paired Cloud owner may share this device with members using the same ordinary Windows account file and command permissions without another local prompt.' '配对账号所有者可共享设备；成员使用当前普通 Windows 账户相同的文件和命令权限，无需本机再次确认。'
ConfirmLocalOperation $operation
""")
    if numbers(version) >= numbers("v0.7.1"):
        text = windows_recovery(text, replace_exact)
    raw = text.encode()
    return b"& {\n" + raw + b"\n}\n", b"& {\n" + raw + b"\n} -RepairStartup\n"


def write_tar(path, files):
    with tarfile.open(path, "w:gz") as tf:
        for name, data in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o444
            entry.mtime = 0
            tf.addfile(entry, io.BytesIO(data))
