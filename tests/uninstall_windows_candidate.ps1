# Synthetic lifecycle and syntax tests; no real tray, Task Scheduler, or relay.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$template=Join-Path $root 'scripts/release-templates/uninstall-remote-windows.ps1'
$text=[IO.File]::ReadAllText($template)
$tokens=$null;$errors=$null
[void][Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('Uninstaller syntax: '+($errors|Out-String))}
try{& ([ScriptBlock]::Create($text));throw 'Unrendered template unexpectedly executed.'}
catch{if($_.Exception.Message -notmatch 'Unrendered or invalid exact-version'){throw}}
$rendered=$text.Replace('@AIC_VERSION@','v0.7.1').Replace('@AIC_AGENT_SHA256@',('a'*64)).Replace('@AIC_AGENT_SIZE@','100').Replace('@AIC_TRAY_SHA256@',('b'*64)).Replace('@AIC_TRAY_SIZE@','50').Replace('@AIC_RELEASE_ORIGIN@','https://example.invalid')
$tokens=$null;$errors=$null
[void][Management.Automation.Language.Parser]::ParseInput($rendered,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('Rendered uninstaller syntax: '+($errors|Out-String))}
# Exercise the actual transaction body after replacing all live OS/native
# preflight dependencies with synthetic equivalents below. No production
# test mode is present, and the original preflight is independently parsed.
$marker=("\nVerifyInstalled\n"+'$version').Replace('\n',[string][char]10)
$start=$text.IndexOf($marker)
if($start -lt 0 -or $text.LastIndexOf($marker) -ne $start){throw 'Ambiguous lifecycle fixture marker.'}
$transaction=$text.Substring($start+1)
$transaction=$transaction.Substring(0,$transaction.LastIndexOf('}'))
function AssertTrue($condition,[string]$detail){if(!$condition){throw $detail}}
function L($en,$zh){return $en}
function Say($en,$zh){Write-Host $en}
function Present($p){return Test-Path -LiteralPath $p}
function FixedPath($p){
    if(!$p.StartsWith($script:fixtureRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Fixture escaped temporary directory.'}
    return $p
}
function Digest($p){return (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant()}
function VerifyInstalled{
    if(!(Present $installed) -or !(Present $launch)){throw 'Synthetic installation changed.'}
}
function InitStartup{}
function StartupInventory{
    if($scenario -ceq 'unknown-task'){throw 'Unknown synthetic task.'}
    if($scenario -ceq 'admin-boot'){return @{Kind='boot';Task=[pscustomobject]@{Name='synthetic-admin-boot';State=3}}}
    if($script:fixtureTask){return @{Kind='tray-task';Task=$script:fixtureTask;Backup=(Present $backupPath)}}
    if(Present $script:shortcutPath){return @{Kind='old';Backup=$false}}
    if(Present $backupPath){return @{Kind='recover-link';Backup=$true}}
    return @{Kind='none';Backup=$false}
}
function ExistingTask{return $script:fixtureTask}
function ReopenShortcutPath{return $script:fixtureReopen}
function ConfirmLink($p,$mode){$null=FixedPath $p;if(!(Present $p)){throw 'Missing mock link.'}}
function ConfirmReopenShortcut($p){ConfirmLink $p 'tray'}
function ConfirmTrayTask($t){if($null -eq $t -or $t.Name -cne 'synthetic-task'){throw 'Unknown synthetic task.'}}
function ReadPairingStatus {
    if($scenario -ceq 'unknown'){return 'unknown'}
    if(!(Present $pairPath)){return 'unpaired'}
    if($scenario -ceq 'revoked'){return 'revoked'}
    return 'paired'
}
function SnapshotPair{if(Present $pairPath){return Digest $pairPath};return $null}
function ExactInstalledProcesses{
    if($scenario -ceq 'busy'){return @([pscustomobject]@{ExecutablePath=$installed})}
    return @()
}
function AssertStoppedProcesses{if(@(ExactInstalledProcesses).Count){throw 'Synthetic active process.'}}
function Start-Process{throw 'Fixture must never start a process.'}
function VerifyTray{AssertTrue (Present $trayExe) 'Synthetic tray missing.'}
function Read-Host{if($scenario -ceq 'cancel'){return 'n'};return 'y'}
function ExecuteCase([string]$scenario,[bool]$successful,[bool]$task=$false){
    $script:fixtureRoot=Join-Path ([IO.Path]::GetTempPath()) ('aic-uninstall-test-'+[Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($script:fixtureRoot)
    try{
        $local=Join-Path $script:fixtureRoot 'Local'
        $prefix=Join-Path $local 'ai-commander'
        [void][IO.Directory]::CreateDirectory($prefix)
        $installed=Join-Path $prefix 'agent-fixture.ps1'
        $launch=Join-Path $prefix 'launch.json'
        $pairPath=Join-Path $prefix 'os-user-pair.json'
        $trayExe=Join-Path $prefix 'agent-tray.exe'
        $canonicalPrefix=$prefix
        $canonicalImage=$installed
        $approved=@{Version='v0.7.1';TraySha=('b'*64)}
        $taskName='synthetic-task'
        $script:shortcutPath=Join-Path $local 'startup.lnk'
        $backupPath=Join-Path $local 'backup.lnk'
        $script:fixtureReopen=Join-Path $local 'reopen.lnk'
        $env:AIC_FIXTURE_SCENARIO=$scenario
        $env:AIC_FIXTURE_PAIR=$pairPath
        $env:AIC_FIXTURE_LOG=Join-Path $local 'events.log'
        [IO.File]::WriteAllText($env:AIC_FIXTURE_LOG,'')
        [IO.File]::WriteAllText($launch,'synthetic launch')
        [IO.File]::WriteAllText((Join-Path $prefix 'preferences'),'keep')
        [IO.File]::WriteAllText((Join-Path $local 'personal'),'never change')
        if($scenario -cne 'unpaired'){[IO.File]::WriteAllText($pairPath,'synthetic noncredential')}
        $script:fixtureTask=$null
        if($task){
            [IO.File]::WriteAllText($trayExe,'synthetic process image not executed')
            $script:fixtureTask=[pscustomobject]@{Name=$taskName;State=3}
            [IO.File]::WriteAllText($backupPath,'old shortcut')
            [IO.File]::WriteAllText($script:fixtureReopen,'reopen shortcut')
        }elseif($scenario -ceq 'old-link'){
            [IO.File]::WriteAllText($script:shortcutPath,'old startup shortcut')
        }
        $script:folder=[pscustomobject]@{}
        Add-Member -InputObject $script:folder -MemberType ScriptMethod -Name DeleteTask -Value {
            param($name,$flags)
            if($name -cne 'synthetic-task' -or $flags -ne 0){throw 'Unexpected synthetic task deletion.'}
            [IO.File]::AppendAllText($env:AIC_FIXTURE_LOG,"task-delete\n")
            $script:fixtureTask=$null
        }
        # Only this inert synthetic native test file can be called by the
        # lifecycle body. It does not use credentials, processes, or network.
        @'
$rest=@($args)
if($rest.Count -eq 1 -and $rest[0] -ceq 'version'){Write-Output 'AI Commander v0.7.1';exit 0}
if($rest.Count -ne 4 -or $rest[0] -cne 'remote' -or $rest[1] -cne '--logout-os-user' -or $rest[2] -cne '--prefix' -or $rest[3] -ine [IO.Path]::GetDirectoryName($env:AIC_FIXTURE_PAIR)){exit 9}
[IO.File]::AppendAllText($env:AIC_FIXTURE_LOG,"logout\n")
if($env:AIC_FIXTURE_SCENARIO -ceq 'revoke-failed'){exit 3}
if(Test-Path -LiteralPath $env:AIC_FIXTURE_PAIR){
    [IO.File]::Delete($env:AIC_FIXTURE_PAIR)
    Write-Output 'Verified OS-user device revocation and local unpair. Existing local consent retained.'
}else{Write-Output 'Verified OS-user pairing status: unpaired.'}
exit 0
'@ | Set-Content -LiteralPath $installed -Encoding UTF8
        $succeeded=$false;$failure=''
        try{& ([ScriptBlock]::Create($transaction));$succeeded=$true}catch{$failure=$_.Exception.Message}
        AssertTrue ($succeeded -eq $successful) ("Unexpected transaction result for "+$scenario+": "+$failure)
        AssertTrue ([IO.File]::ReadAllText((Join-Path $local 'personal')) -ceq 'never change') 'Unrelated fixture changed.'
        $events=[IO.File]::ReadAllText($env:AIC_FIXTURE_LOG)
        if($successful){
            AssertTrue (!(Present $prefix)) 'Installed prefix retained.'
            $backups=@(Get-ChildItem -Directory -LiteralPath $local |Where-Object {$_.Name.StartsWith('ai-commander.uninstalled-')})
            AssertTrue ($backups.Count -eq 1) 'Private backup missing.'
            AssertTrue ((Present (Join-Path $backups[0].FullName 'preferences')) -and !(Present (Join-Path $backups[0].FullName 'os-user-pair.json'))) 'Private backup incorrect.'
            AssertTrue (!(Present $script:shortcutPath) -and !(Present $backupPath) -and !(Present $script:fixtureReopen) -and !$script:fixtureTask) 'Startup remained.'
            AssertTrue ($events.Contains('logout')) 'No native revoke.'
            if($task){AssertTrue ($events.IndexOf('logout') -lt $events.IndexOf('task-delete') -and $events.Contains('task-delete')) 'Task cleanup before revoke.'}
        }else{
            AssertTrue ((Present $prefix) -and (Present $pairPath)) 'Failed path modified installed receipt.'
            AssertTrue (!$events.Contains('task-delete')) 'Failed path touched startup.'
            if($scenario -cne 'revoke-failed'){AssertTrue (!$events.Contains('logout')) 'Failed path attempted revoke.'}
        }
        Write-Host ('PASS synthetic lifecycle '+$scenario)
    }finally{
        # Delete only the test-created GUID directory, never a real profile.
        Remove-Item -LiteralPath $script:fixtureRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
ExecuteCase 'paired' $true $true
ExecuteCase 'unpaired' $true
ExecuteCase 'revoked' $true $true
ExecuteCase 'old-link' $true
ExecuteCase 'cancel' $false $true
ExecuteCase 'unknown' $false $true
ExecuteCase 'unknown-task' $false
ExecuteCase 'admin-boot' $false
ExecuteCase 'revoke-failed' $false $true
ExecuteCase 'busy' $false
