"""Version-gated installer recovery; historical signed script bytes are unchanged.

Only outer installer orchestration changes. All account binding, pair status,
owner approval, grant verification, readiness and upgrade CAS stay in the
existing exact native executable.
"""


def linux_recovery(text, replace_exact):
    helper = r'''
# An interrupted first installation has no completed CLI/locale marker and
# no effective startup. Refuse unknown/edited units, drop-ins and links.
recovering_first_install=0
missing_recovery_unit() {
    [ ! -e "$existing_dest" ] && [ ! -L "$existing_dest" ] &&
    [ "$(systemctl show -p LoadState ai-commander.service 2>/dev/null || :)" = LoadState=not-found ] &&
    [ "$(systemctl show -p MainPID ai-commander.service 2>/dev/null || :)" = MainPID=0 ] &&
    [ "$(systemctl show -p ActiveState ai-commander.service 2>/dev/null || :)" = ActiveState=inactive ] &&
    [ "$(systemctl show -p FragmentPath ai-commander.service 2>/dev/null || :)" = FragmentPath= ] &&
    [ "$(systemctl show -p DropInPaths ai-commander.service 2>/dev/null || :)" = DropInPaths= ] || return 1
    for base in /etc/systemd/system /run/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
        [ -e "$base" ] || [ -L "$base" ] || continue
        [ -d "$base" ] && [ -r "$base" ] && [ -x "$base" ] || return 1
        for path in "$base/ai-commander.service" "$base/ai-commander.service.d" "$base"/*.wants/ai-commander.service "$base"/*.requires/ai-commander.service "$base"/*.upholds/ai-commander.service; do
            [ ! -e "$path" ] && [ ! -L "$path" ] || return 1
        done
    done
}
first_install_layout() {
    root_safe_ancestors "$prefix" && [ -d "$prefix" ] && [ ! -L "$prefix" ] &&
    [ "$(canonical_directory "$prefix")" = "$prefix" ] && [ "$(stat -c '%u:%a' "$prefix")" = "$uid:700" ] &&
    missing_recovery_unit || return 1
    for path in "$locale_path" "$home/.local/bin/ai-commander"; do
        [ ! -e "$path" ] && [ ! -L "$path" ] || return 1
    done
    for path in "$prefix"/* "$prefix"/.[!.]* "$prefix"/..?*; do
        [ -e "$path" ] || [ -L "$path" ] || continue
        case "${path##*/}" in
            agent) mode=700; limit=536870912;;
            launch.json) mode=600; limit=2097152;;
            os-user-pair.json|.revoked-pair-*.json) mode=600; limit=8192;;
            .upgrade.json) mode=600; limit=2098176;;
            *) return 1;;
        esac
        [ -f "$path" ] && [ ! -L "$path" ] &&
        [ "$(stat -c '%u:%a:%h' "$path")" = "$uid:$mode:1" ] &&
        [ "$(stat -c %s "$path")" -le "$limit" ] || return 1
    done
}
recovery_pair_stamp() {
    p="$prefix/os-user-pair.json"
    if [ ! -e "$p" ] && [ ! -L "$p" ]; then printf '%s\n' absent; return; fi
    [ -f "$p" ] && [ ! -L "$p" ] &&
    [ "$(stat -c '%u:%a:%h' "$p")" = "$uid:600:1" ] &&
    [ "$(stat -c %s "$p")" -le 8192 ] || return 1
    pair_identity=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$p") || return 1
    pair_digest=$(sha256sum "$p" | awk '{print $1}') || return 1
    [ "$pair_identity" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$p")" ] || return 1
    printf '%s:%s\n' "$pair_identity" "$pair_digest"
}
recovery_status() {
    status=$("$installed" remote --status-os-user-pair --prefix "$prefix") || return 1
    case "$status" in
        'Verified OS-user pairing status: paired.'|'Verified OS-user pairing status: revoked.'|'Verified OS-user pairing status: unpaired.')
            printf '%s\n' "$status";;
        *) return 1;;
    esac
}
recovery_original_snapshot() {
    first_install_layout &&
    [ "$before_hash" = "$(sha256sum "$receipt" | awk '{print $1}')" ] &&
    [ "$installed_sha" = "$(sha256sum "$installed" | awk '{print $1}')" ] &&
    [ "$before_receipt" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$receipt")" ] &&
    [ "$before_image" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$installed")" ] &&
    [ "$pair_before" = "$(recovery_pair_stamp)" ]
}
recovery_policy_snapshot() {
    # Existing independent receipt preflight rejects duplicate/unknown
    # fields; native upgrade independently validates the exact policy.
    # Permit canonical field reordering and only the admitted image digest
    # to differ afterward, never a changed root, name or consent.
    sed -e '/^  "sha256": /d' -e 's/,$//' "$1" | LC_ALL=C sort
}
recover_first_install() {
    first_install_layout || fail 'Existing systemd unit is not the exact supported unit, or the installation is not an incomplete first install. No changes made.'
    pair_before=$(recovery_pair_stamp) || fail 'Existing pair file could not be safely identified; no changes made.'
    recovery_original_snapshot || fail 'Existing installation changed; no changes made.'
    cp -- "$receipt" "$tmp/recovery-prior-launch"
    recovery_original_snapshot && cmp -s "$receipt" "$tmp/recovery-prior-launch" || fail 'Existing receipt changed; no changes made.'
    recovery_policy_snapshot "$tmp/recovery-prior-launch" >"$tmp/recovery-prior-policy"
    old_status=
    # A native image CAS journal prevents even native status until upgraded.
    # Recovery of that exact CAS can be approved, but no pairing/startup may
    # proceed before a subsequent authenticated native status.
    if [ "$journal_present" = 0 ]; then
        old_status=$(recovery_status) || fail 'Pairing status unavailable or unverified. No credentials were removed and no pairing was attempted.'
        printf '%s\n' "$old_status" >/dev/tty || fail 'Local terminal required.'
    fi
    if [ "$chinese" = 1 ]; then
        printf '\n首次安装未完成且没有自启服务。保留原账户、工作目录、设备名和已同意的权限。已撤销或未配对时需所有者重新批准；仅在本机授权与连接验证通过后创建并启动服务。\n' >/dev/tty || fail 'Local terminal required.'
    else
        printf '\nFirst installation incomplete; no startup service exists. Retain the original account, working directory, name and permission consent. A revoked or unpaired device requires new owner approval. Create and start the service only after native grant and readiness verification.\n' >/dev/tty || fail 'Local terminal required.'
    fi
    confirm_local_operation 'Cancelled; existing local pairing retained.'
    recovery_original_snapshot || fail 'Existing installation or startup changed; no changes made.'
    if [ -n "$old_status" ]; then
        [ "$old_status" = "$(recovery_status)" ] || fail 'Pairing status changed after local confirmation; rerun to approve the current state.'
    fi
    if [ "$upgrade_needed" = 1 ]; then
        download_package
        recovery_original_snapshot || fail 'Installation or startup changed during package download; no upgrade performed.'
        "$binary" upgrade --prefix "$prefix" --sha256 "$agent_sha" --from-sha256 "$installed_sha" --preserve-os-user ||
            fail 'Exact stopped native upgrade not confirmed. Rerun this same verified package; no service started.'
    fi
    first_install_layout &&
    [ "$(sha256sum "$installed" | awk '{print $1}')" = "$agent_sha" ] &&
    [ ! -e "$prefix/.upgrade.json" ] && [ ! -L "$prefix/.upgrade.json" ] &&
    [ "$pair_before" = "$(recovery_pair_stamp)" ] ||
        fail 'Local installation or pairing changed; no service started.'
    current_status=$(recovery_status) || fail 'Pairing status unavailable or unverified. No credentials were removed and no pairing was attempted.'
    [ -z "$old_status" ] || [ "$old_status" = "$current_status" ] ||
        fail 'Pairing status changed after local confirmation; rerun to approve the current state.'
    # The actual native status validated the current held launch and exact
    # executable. Native CAS above retains all policy bytes except digest.
    # The common installer checks this exact snapshot after verification.
    cp -- "$receipt" "$tmp/expected-launch"
    first_install_layout && cmp -s "$receipt" "$tmp/expected-launch" &&
    [ "$pair_before" = "$(recovery_pair_stamp)" ] ||
        fail 'Local receipt changed before native recovery.'
    recovery_policy_snapshot "$tmp/expected-launch" >"$tmp/recovery-final-policy"
    cmp -s "$tmp/recovery-prior-policy" "$tmp/recovery-final-policy" || fail 'Original local policy changed; no recovery attempted.'
    if [ "$upgrade_needed" = 0 ]; then cmp -s "$tmp/recovery-prior-launch" "$tmp/expected-launch" || fail 'Original local receipt changed; no recovery attempted.'; fi
    recovering_first_install=1
    if [ "$current_status" != 'Verified OS-user pairing status: paired.' ]; then
        "$installed" remote --repair-os-user-pair --prefix "$prefix" ||
            fail 'Pairing repair not confirmed; no service started.'
        [ "$(recovery_status)" = 'Verified OS-user pairing status: paired.' ] ||
            fail 'New pairing status could not be authenticated; no service started.'
    fi
    recovery_pair_before_verify=$(recovery_pair_stamp) || fail 'Private pair file could not be verified.'
}
'''
    text = replace_exact(text, 'if [ "$existing" = 1 ]; then\n    make_existing_stage\n    verify_existing_unit || fail \'Existing systemd unit is missing or is not the exact supported unit. Nothing was changed; inspect the local installation.\'',
                         helper + '\nif [ "$existing" = 1 ]; then\n    make_existing_stage\n    if ! verify_existing_unit; then\n        recover_first_install\n    else')
    text = replace_exact(text, '''    esac
fi
download_package
load=$(systemctl show -p LoadState ai-commander.service 2>/dev/null) || :''', '''    esac
    fi
fi
if [ "$recovering_first_install" = 0 ]; then
download_package
load=$(systemctl show -p LoadState ai-commander.service 2>/dev/null) || :''')
    text = replace_exact(text, 'private_exact() {\n', 'fi\nprivate_exact() {\n')
    text = replace_exact(text, '''verify_install || fail 'Fresh dormant installation receipt or binary identity mismatch; no pairing attempted.'
for path in state os-user-pair.json .upgrade.json; do''', '''verify_install || fail 'Dormant installation receipt or binary identity mismatch; no pairing attempted.'
if [ "$recovering_first_install" = 0 ]; then
for path in state os-user-pair.json .upgrade.json; do''')
    text = replace_exact(text, '''"$prefix/agent" remote --pair-os-user --prefix "$prefix" || fail 'Dormant pairing failed; installation retained, no service started.'
verify_install''', '''"$prefix/agent" remote --pair-os-user --prefix "$prefix" || fail 'Dormant pairing failed; installation retained, no service started.'
fi
verify_install''')
    text = replace_exact(text, "\"$prefix/agent\" remote --verify-os-user --prefix \"$prefix\" || fail 'Dormant grant verification failed; no service started.'",
                         '''verify_output=$("$prefix/agent" remote --verify-os-user --prefix "$prefix") || fail 'Dormant grant verification failed; no service started.'
printf '%s\\n' "$verify_output"
[ "$verify_output" = 'Dormant grant verified. Device remains inactive; no tool access was enabled.' ] ||
    fail 'Dormant grant verification was not authenticated; no service started.'
if [ "$recovering_first_install" = 1 ]; then
    first_install_layout && [ "$recovery_pair_before_verify" = "$(recovery_pair_stamp)" ] ||
        fail 'Local pairing or startup changed during grant verification.'
fi''')
    text = replace_exact(text, '''private_exact "$prefix/os-user-pair.json" 600 || fail 'Verified pair receipt changed before boot; no service created.'
printf''', '''private_exact "$prefix/os-user-pair.json" 600 || fail 'Verified pair receipt changed before boot; no service created.'
if [ "$recovering_first_install" = 1 ]; then
    first_install_layout && [ "$recovery_pair_before_verify" = "$(recovery_pair_stamp)" ] ||
        fail 'Local pairing or startup changed during readiness probe; no service created.'
fi
printf''')
    text = replace_exact(text, '''[ "$load" = LoadState=not-found ] || fail 'Service appeared before registration; no existing service was modified.'
[ "$(id''', '''[ "$load" = LoadState=not-found ] || fail 'Service appeared before registration; no existing service was modified.'
if [ "$recovering_first_install" = 1 ]; then
    first_install_layout && verify_install && [ "$recovery_pair_before_verify" = "$(recovery_pair_stamp)" ] ||
        fail 'Local pairing or startup changed before registration.'
fi
[ "$(id''')
    return text


def windows_recovery(text, replace_exact):
    helper = r'''
# Only an exact first install stopped before locale/tray/startup publication
# qualifies for automatic detection. Already completed installs retain their
# original repeat behavior; an edited/conflicting startup is never adopted.
function RecoveryPathPresent([string]$path){
 if(!$path){return $false}
 $parent=Split-Path -Parent $path;$leaf=Split-Path -Leaf $path
 return (@(Get-ChildItem -LiteralPath $parent -Force|Where-Object {$_.Name -ieq $leaf}).Count -ne 0)
}
function IsInterruptedFirstInstall {
 if($inventory.Kind -cne 'none' -or $observedTray -cne 'absent' -or $trayRecovery -or $script:legacyAclNeeded){return $false}
 $items=@(Get-ChildItem -LiteralPath $prefix -Force)
 foreach($item in $items){
   if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
   if($item.Name -cnotin @('agent.exe','launch.json','os-user-pair.json','.upgrade.json') -and $item.Name -cnotmatch '^\.revoked-pair-[0-9a-f-]{36}\.json$'){return $false}
 }
 $reopen=ReopenShortcutPath
 if(!$script:shortcutPath -or (RecoveryPathPresent $script:shortcutPath) -or (RecoveryPathPresent $backupPath) -or (RecoveryPathPresent $reopen)){return $false}
 return $true
}
'''
    text = replace_exact(text, '$existing=Test-Path -LiteralPath $prefix\n', helper + '\n$existing=Test-Path -LiteralPath $prefix\n$interruptedFirstInstall=$false;$initialInterruptedStatus=$null\n')
    old_return = '''if($pairStatus -ceq 'paired' -and !$RepairStartup){Say "AI Commander $($approved.Version) already up to date. Pairing is valid; nothing changed." "AI Commander $($approved.Version) 已是最新版本，配对有效，没有更改。";return}'''
    text = replace_exact(text, old_return, '''if($pairStatus -ceq 'paired' -and !$RepairStartup){
        if($observedTray -ceq 'absent' -and !$trayRecovery -and !(Test-Path -LiteralPath $localePath) -and !$ForegroundOnly){
          InitStartup;$inventory=StartupInventory
          $interruptedFirstInstall=IsInterruptedFirstInstall
        }
        if(!$interruptedFirstInstall){Say "AI Commander $($approved.Version) already up to date. Pairing is valid; nothing changed." "AI Commander $($approved.Version) 已是最新版本，配对有效，没有更改。";return}
      }''')
    text = replace_exact(text, ''' $pairBefore=SnapshotPair
 if($null -eq $pairBefore -and ($operation -ne 'REPAIR' -or $pairStatus -cne 'unpaired')){throw 'Missing existing pairing; exact upgrade or startup repair cannot proceed.'}
 if($ForegroundOnly){throw 'Existing startup and pairing are retained; invoke the native foreground/tray explicitly instead of switching setup mode.'}
 InitStartup;$inventory=StartupInventory''', ''' $pairBefore=SnapshotPair
 if($ForegroundOnly){throw 'Existing startup and pairing are retained; invoke the native foreground/tray explicitly instead of switching setup mode.'}
 InitStartup;$inventory=StartupInventory
 $interruptedFirstInstall=IsInterruptedFirstInstall
 if($inventory.Kind -ceq 'none' -and $observedTray -ceq 'absent' -and !$trayRecovery -and !(Test-Path -LiteralPath $localePath) -and !$interruptedFirstInstall -and !$RepairStartup){throw 'Unexpected incomplete-installation layout; no startup attempted.'}
 if($interruptedFirstInstall){
   AssertStoppedProcesses
   if(!(Test-Path -LiteralPath $journalPath)){
     $initialInterruptedStatus=ReadPairingStatus
     if($initialInterruptedStatus -ceq 'unknown'){throw 'Pairing status unavailable; no startup repair or re-pair attempted.'}
   }
 }
 if($null -eq $pairBefore -and ($operation -ne 'REPAIR' -or $pairStatus -cne 'unpaired') -and !($interruptedFirstInstall -and $initialInterruptedStatus -ceq 'unpaired')){throw 'Missing existing pairing; exact upgrade or startup repair cannot proceed.'}''')
    text = replace_exact(text, '''if($mode -ceq 'tray'){
 if($operation -ceq 'INSTALL')''', '''if($interruptedFirstInstall){
 Say 'First installation incomplete; no startup task exists. Retain the original account, directory, device name and permission consent. A revoked or unpaired device requires new owner approval. Startup requires native grant and readiness verification.' '首次安装未完成且没有自启任务。保留原账户、工作目录、设备名和已同意的权限；已撤销或未配对时需所有者重新批准，本机授权和连接验证通过后才能创建自启。'
}
if($mode -ceq 'tray'){
 if($operation -ceq 'INSTALL')''')
    text = replace_exact(text, ''' if($existing){StopApprovedTrayAfterConsent}''', ''' if($existing){
   if($interruptedFirstInstall){
     $inventory=StartupInventory
     if(!(IsInterruptedFirstInstall) -or (SnapshotPair) -cne $pairBefore){throw 'Interrupted installation state changed before confirmation; no startup attempted.'}
     AssertStoppedProcesses
     if((Digest $installed) -cne $observed -or (PolicySnapshot (AssertLocalV3 $launch $expectedName $config.sha256)) -cne $priorPolicy){throw 'Original local policy or exact executable changed after local confirmation; no startup attempted.'}
     if($initialInterruptedStatus -and (ReadPairingStatus) -cne $initialInterruptedStatus){throw 'Pairing status changed after local confirmation; rerun to approve the current state.'}
   }else{StopApprovedTrayAfterConsent}
 }''')
    # The template uses one leading space on this native status check;
    # distinguish the earlier read-only discovery query by its follow-up.
    text = replace_exact(text, ''' }elseif($operation -in @('UPGRADE','RECOVER')){
   AssertStoppedProcesses
   $artifact=Join-Path $stage 'agent.exe'
''',
                         ''' }elseif($operation -in @('UPGRADE','RECOVER')){
    AssertStoppedProcesses
    if($interruptedFirstInstall -and $null -eq $pairBefore){
      # Windows native upgrade needs an existing exact owner-paired receipt.
      # Do not modify that requirement: use the already-approved old native
      # repair operation, then preserve its newly approved pair through CAS.
      if($operation -cne 'UPGRADE' -or $initialInterruptedStatus -cne 'unpaired'){throw 'Exact previous dormant pairing unavailable; no upgrade attempted.'}
      RepairPairing 'unpaired'
      $pairBefore=SnapshotPair
      if($null -eq $pairBefore -or (PolicySnapshot (AssertLocalV3 $launch $expectedName $observed)) -cne $priorPolicy){throw 'New owner pairing or prior local policy changed; no upgrade attempted.'}
      $initialInterruptedStatus='paired';$pairConsent=$false
    }
    $artifact=Join-Path $stage 'agent.exe'
''')
    text = replace_exact(text, ''' $pairStatus=ReadPairingStatus
 if($pairStatus -ceq 'unknown'){throw (L 'Pairing status could not be authenticated; no re-pair or startup attempted.' ''',
                         ''' $pairStatus=ReadPairingStatus
 if($interruptedFirstInstall -and $initialInterruptedStatus -and $pairStatus -cne $initialInterruptedStatus){throw 'Pairing status changed after local confirmation; rerun to approve the current state.'}
 if($pairStatus -ceq 'unknown'){throw (L 'Pairing status could not be authenticated; no re-pair or startup attempted.' ''')
    text = replace_exact(text, ''' $pairHash=$pairBefore
 # Store language independently''', ''' $pairHash=$pairBefore
 if($interruptedFirstInstall){
   $inventory=StartupInventory
   if(!(IsInterruptedFirstInstall)){throw 'Startup appeared before grant verification; no startup attempted.'}
   AssertStoppedProcesses
   $verified=@(& $installed remote --verify-os-user --prefix $prefix)
   $rc=$LASTEXITCODE;$verified|Write-Output
   if($rc -ne 0 -or @($verified|Where-Object {$_ -ceq 'Dormant grant verified. Device remains inactive; no tool access was enabled.'}).Count -ne 1 -or (Digest $launch) -cne $receiptHash -or (SnapshotPair) -cne $pairBefore){throw 'Dormant grant verification failed; no startup.'}
 }
 # Store language independently''')
    # Keep the existing native locale and tray publication code byte-for-byte
    # in a function. An interrupted first install delays these completion
    # markers until authenticated readiness, so another probe failure is
    # recoverable by precisely the same normal installer.
    begin = text.index(' # Store language independently')
    end = text.index(" if($mode -ceq 'foreground'){", begin)
    block = text[begin:end]
    text = replace_exact(text, block, ' function PublishVerifiedPreferences {\n' + block + ' }\n if(!$interruptedFirstInstall){PublishVerifiedPreferences}\n')
    text = replace_exact(text, ''' $now=StartupInventory
 if($now.Kind -cne $inventory.Kind){throw 'Startup configuration changed during preparation; no duplicate task or link.'}''', ''' $now=StartupInventory
 if($now.Kind -cne $inventory.Kind){throw 'Startup configuration changed during preparation; no duplicate task or link.'}
 if($interruptedFirstInstall){
   if(!(IsInterruptedFirstInstall)){throw 'Local startup appeared during readiness; no new startup attempted.'}
   PublishVerifiedPreferences
   $now=StartupInventory
   if($now.Kind -cne $inventory.Kind){throw 'Startup configuration changed during preparation; no duplicate task or link.'}
 }''')
    return text
