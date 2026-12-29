# Native Windows CI, actual published package, no production pairing.
param([string]$Installer = 'scripts/install-remote-windows.ps1')
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'Disposable CI runner required.' }
$installerPath=(Resolve-Path -LiteralPath $Installer).Path
# The Agent and Cloud now live in separate workspaces. The historical
# mixed-workspace fixture still has its dashboard under the same root.
$workspace=Split-Path -Parent $PSScriptRoot
$dashboardPath=Join-Path $workspace 'frontend\src\dashboard-core.js'
if(-not(Test-Path -LiteralPath $dashboardPath -PathType Leaf)){
    $dashboardPath=Join-Path (Split-Path -Parent $workspace) 'cloud-peer\frontend\src\dashboard-core.js'
}
if(-not(Test-Path -LiteralPath $dashboardPath -PathType Leaf)){throw 'Exact dashboard source not found'}
$dashboard=[IO.File]::ReadAllText($dashboardPath)
$commandMatch=[regex]::Match($dashboard,'const installCommands=Object\.freeze\(\{linux:"(?:\\.|[^"\\])*",windows:("(?:\\.|[^"\\])*")\}\);')
if(-not $commandMatch.Success){throw 'Could not extract exact dashboard copy command'}
$shortCommand=(('{'+'"command":'+$commandMatch.Groups[1].Value+'}') | ConvertFrom-Json).command
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ("aic-online-$nonce")
$userName="aic"+$nonce.Substring(0,12)
$sid=$null; $standard=$null; $cred=$null; $failure=$null; $fixtureProcess=$null
function Check([bool]$ok,[string]$label) { if(-not $ok){throw $label}; Write-Host "PASS $label" }
try {
    New-Item -ItemType Directory -Path $base | Out-Null
    $copy=Join-Path $base 'installer.ps1'
    Copy-Item -LiteralPath $installerPath -Destination $copy
    [IO.File]::WriteAllText((Join-Path $base 'short-command.txt'),$shortCommand,[Text.UTF8Encoding]::new($false))
    $elevated=$false
    try { & $copy -InstallOnly -Root (Join-Path $base 'ElevatedRoot') -Prefix (Join-Path $base 'Elevated') }
    catch { $elevated=$_.Exception.Message.Contains('non-administrator') }
    Check ($elevated -and -not(Test-Path (Join-Path $base 'ElevatedRoot'))) 'elevated wrapper refused before mutation'
    $random=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try {$rng.GetBytes($random)} finally {$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $userName -Password $secure -Description 'Disposable online installation fixture' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not(Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $local}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Check (-not(Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid})) 'ordinary fixture account'
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$secure); $secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture access grant failed'}
    # Disposable loopback HTTP fixture exercises native PS5 irm|iex with
    # the original installer body and no production pairing.
    $fixtureScript=Join-Path $base 'outer-fixture.py'
    $fixtureCode=@'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
base=Path(sys.argv[1])
class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*_):pass
    def do_GET(self):
        with (base/"request-log.txt").open("a") as stream:
            stream.write(self.path+"\n")
        status=200
        raw=(base/"installer.ps1").read_bytes()
        wrapped=b"& {\n"+raw+b"\n}"
        if self.path=="/exact":
            body=wrapped+b"\n"
        elif self.path=="/isolated":
            body=wrapped+b' -Root $root -Prefix $prefix -Name "synthetic-online-ci" -InstallOnly\n'
        elif self.path=="/bad-inner":
            body=wrapped+b' -Root $root -Prefix $prefix -Name "synthetic-online-ci" -InstallOnly -PackageFile $bad\n'
        else:
            status=404
            body=b""
        self.send_response(status)
        self.send_header("Content-Type","text/plain")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Connection","close")
        self.end_headers()
        if body:self.wfile.write(body)
        self.close_connection=True
server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
(base/"fixture-port.txt").write_text(str(server.server_port))
server.serve_forever()
'@
    [IO.File]::WriteAllText($fixtureScript,$fixtureCode,[Text.UTF8Encoding]::new($false))
    $python=(Get-Command python -ErrorAction Stop).Source
    $fixtureProcess=Start-Process -FilePath $python -ArgumentList @('-u',('"{0}"' -f $fixtureScript),('"{0}"' -f $base)) -PassThru
    $fixtureDeadline=[DateTime]::UtcNow.AddSeconds(10)
    $portPath=Join-Path $base 'fixture-port.txt'
    while(-not(Test-Path -LiteralPath $portPath)){
        if($fixtureProcess.HasExited -or [DateTime]::UtcNow -gt $fixtureDeadline){throw 'outer fixture startup failed'}
        Start-Sleep -Milliseconds 50
    }
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$expectedSid='__SID__'
$installer=Join-Path $base 'installer.ps1'
$report=Join-Path $base 'report.txt'
function FileSha256([string]$file) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
        finally { $stream.Dispose() }
    } finally { $algorithm.Dispose() }
}
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label}; Add-Content -LiteralPath $report -Value "PASS $label"}
function ExpectFailure([scriptblock]$run,[string]$message,[string]$label){
    $ok=$false
    try{& $run}catch{
        $ok=$_.Exception.Message.Contains($message)
        if(-not $ok){
            Add-Content -LiteralPath $report -Value ('DETAIL '+$_.Exception.GetType().FullName+': '+$_.Exception.Message)
            Add-Content -LiteralPath $report -Value ('POSITION '+$_.InvocationInfo.PositionMessage)
            Add-Content -LiteralPath $report -Value ('STACK '+$_.ScriptStackTrace)
        }
    }
    if(-not $ok){Add-Content -LiteralPath $report -Value ('EXPECTED '+$message)}
    Check $ok $label
}
$env:AIC_ONLINE_INSTALL_TEST_ANSWER='CANCEL'
function Read-Host {param($Prompt) return $env:AIC_ONLINE_INSTALL_TEST_ANSWER}
$prefix=$null
$root=$null
$bad=Join-Path $base 'bad.zip'
$exit=0
try {
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($id)
    Check ($id.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'standard account actual token'
    Add-Content -LiteralPath $report -Value ('PROFILE env='+$env:USERPROFILE+' known='+[Environment]::GetFolderPath('UserProfile'))
    Add-Content -LiteralPath $report -Value ('LOCALAPPDATA env='+$env:LOCALAPPDATA+' known='+[Environment]::GetFolderPath('LocalApplicationData'))
    Add-Content -LiteralPath $report -Value ('PLATFORM os='+$env:OS+' arch='+$env:PROCESSOR_ARCHITECTURE+' x64='+[Environment]::Is64BitProcess+' adminSID='+@($id.Groups | Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count)
    # Start-Process with alternate credentials may inherit the runner environment
    # or correctly initialize the child profile. Validate the actual token SID
    # against its registered profile; neither case may use the administrator path.
    $ownProfile=[Environment]::GetFolderPath('UserProfile')
    $accountName=$id.Name.Split('\')[-1]
    $profileKey=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$expectedSid")
    if(-not $profileKey){throw 'Actual standard-account profile registry key missing'}
    try{$registeredProfile=[Environment]::ExpandEnvironmentVariables([string]$profileKey.GetValue('ProfileImagePath'))}
    finally{$profileKey.Dispose()}
    Check (-not [string]::IsNullOrWhiteSpace($ownProfile) -and
        (Split-Path -Path $ownProfile -Leaf) -ieq $accountName -and
        $registeredProfile -ieq $ownProfile -and
        (Test-Path -LiteralPath $ownProfile -PathType Container)) 'actual standard-account personal profile'
    $ownLocal=Join-Path $ownProfile 'AppData\Local'
    $knownLocal=[Environment]::GetFolderPath('LocalApplicationData')
    Check ([string]::IsNullOrEmpty($knownLocal) -or $knownLocal -ieq $ownLocal) 'local application data belongs to standard account'
    $ownTemp=Join-Path $ownLocal 'Temp'
    foreach($directory in @((Join-Path $ownProfile 'AppData'),$ownLocal,$ownTemp)){
        if(-not(Test-Path -LiteralPath $directory)){New-Item -ItemType Directory -Path $directory | Out-Null}
    }
    $env:USERPROFILE=$ownProfile
    $env:LOCALAPPDATA=$ownLocal
    $env:TEMP=$ownTemp
    $env:TMP=$ownTemp
    $prefix=Join-Path $env:LOCALAPPDATA 'aic-online-test'
    $root=Join-Path $env:USERPROFILE 'aic-online-allowed'
    ExpectFailure {& $installer -Root $root -Prefix $prefix -Name 'synthetic' -InstallOnly} 'Cancelled' 'cancel refuses before download'
    Check (-not(Test-Path $root) -and -not(Test-Path $prefix)) 'cancel no state changes'
    $env:AIC_ONLINE_INSTALL_TEST_ANSWER='INSTALL'
    [IO.File]::WriteAllBytes($bad,[byte[]](1,2,3,4))
    ExpectFailure {& $installer -Root $root -Prefix $prefix -Name 'synthetic' -InstallOnly -PackageFile $bad} 'checksum mismatch' 'bad package refused'
    Check (-not(Test-Path $root) -and -not(Test-Path $prefix)) 'bad package no state changes'
    ExpectFailure {& $installer -Root $root -Prefix (Join-Path $root 'Overlap') -Name 'synthetic' -InstallOnly} 'must not overlap' 'overlap refused'
    Check (-not(Test-Path $root)) 'overlap no state changes'
    # Execute the exact copied PowerShell command. The outer transport is
    # isolated, so CI never pairs with the public relay. The actual route bytes
    # are independently checked by the real relay HTTP test.
    $short=[scriptblock]::Create([IO.File]::ReadAllText((Join-Path $base 'short-command.txt')))
    function FixtureInvokeRestMethod {
        [CmdletBinding()]
        param([string]$Uri)
        if($Uri -cne 'https://ai-commander.hcsi.cc/install/windows.ps1'){
            throw 'Unexpected outer bootstrap URL'
        }
        # Only the public bootstrap URL is rewritten on the disposable
        # fixture. The native PowerShell 5 irm|iex pipeline is unmodified.
        $port=[int](Get-Content -LiteralPath (Join-Path $base 'fixture-port.txt'))
        $fixtureUrl="http://127.0.0.1:$port/$env:AIC_SHORT_MODE"
        Microsoft.PowerShell.Utility\Invoke-RestMethod $fixtureUrl
    }
    $originalIrm=Get-Alias -Name irm
    $originalIrmTarget=$originalIrm.Definition
    $originalIrmOptions=$originalIrm.Options
    Set-Alias -Name irm -Value FixtureInvokeRestMethod -Scope Script -Option $originalIrmOptions -Force
    Check ((Get-Alias -Name irm).Definition -ceq 'FixtureInvokeRestMethod' -and
        (Get-Alias -Name irm).Options -eq $originalIrmOptions) 'ordinary PowerShell irm alias options preserved'
    Check ((Get-Alias -Name iex).Definition -ceq 'Invoke-Expression') 'actual native PowerShell iex'
    $env:AIC_SHORT_MODE='bad-inner'
    $env:AIC_ONLINE_INSTALL_TEST_ANSWER='INSTALL'
    ExpectFailure {& $short} 'checksum mismatch' 'direct irm pipe refuses corrupt released package before installation'
    Check (-not(Test-Path $root) -and -not(Test-Path $prefix)) 'direct pipe package failure no state changes'
    $env:AIC_SHORT_MODE='exact'
    $env:AIC_ONLINE_INSTALL_TEST_ANSWER='CANCEL'
    ExpectFailure {& $short} 'Cancelled' 'actual script-block downloaded via irm and executed by native iex; ordinary-account cancellation'
    Check (-not(Test-Path (Join-Path $env:USERPROFILE 'aic-allowed')) -and -not(Test-Path (Join-Path $env:LOCALAPPDATA 'ai-commander'))) 'direct cancellation leaves default state untouched'
    $env:AIC_SHORT_MODE='isolated'
    $env:AIC_ONLINE_INSTALL_TEST_ANSWER='INSTALL'
    # Actual HTTPS download uses the installed wrapper's fixed published package URL and digest.
    # InstallOnly deliberately performs no connection or pairing with the production relay.
    & $short
    Set-Alias -Name irm -Value $originalIrmTarget -Scope Script -Option $originalIrmOptions -Force
    Check ((Get-Alias -Name irm).Definition -ceq $originalIrmTarget -and
        (Get-Alias -Name irm).Options -eq $originalIrmOptions) 'ordinary PowerShell irm alias restored'
    $agent=Join-Path $prefix 'agent.exe'
    $launch=Join-Path $prefix 'launch.json'
    Check ((Test-Path $agent -PathType Leaf) -and (Test-Path $launch -PathType Leaf)) 'actual published artifact installed'
    $hash=(FileSha256 $agent)
    $conf=(FileSha256 $launch)
    Check (-not(Test-Path (Join-Path $prefix 'state\credential.json'))) 'no auto-pair or production call'
    ExpectFailure {& $installer -Root $root -Prefix $prefix -Name 'synthetic' -InstallOnly} 'already exists' 'existing install refused'
    Check ((FileSha256 $agent) -eq $hash -and (FileSha256 $launch) -eq $conf) 'installed artifact and config preserved'
    Check (@(Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Filter 'aic-download-*').Count -eq 0) 'temporary package removed'
} catch {
    Add-Content -LiteralPath $report -Value ('FAIL '+$_.Exception.Message)
    Add-Content -LiteralPath $report -Value ('DETAIL '+$_.InvocationInfo.PositionMessage)
    $exit=1
} finally {
    try {
        Remove-Item Env:AIC_ONLINE_INSTALL_TEST_ANSWER -ErrorAction SilentlyContinue
        Remove-Item Env:AIC_SHORT_MODE -ErrorAction SilentlyContinue
        foreach($p in @($prefix,$root)){
            if($p -and (Test-Path -LiteralPath $p)){Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop}
            if($p -and (Test-Path -LiteralPath $p)){throw "Fixture path remained after cleanup: $p"}
        }
        Check $true 'ordinary account fixture files removed'
    } catch {
        Add-Content -LiteralPath $report -Value ('FAIL cleanup '+$_.Exception.Message)
        Add-Content -LiteralPath $report -Value ('DETAIL '+$_.InvocationInfo.PositionMessage)
        $exit=1
    }
}
if($exit -eq 0){Add-Content -LiteralPath $report -Value 'COMPLETE all ordinary-account checks and cleanup passed'}
Add-Content -LiteralPath $report -Value ('REQUESTED EXIT CODE '+$exit)
exit $exit
'@
    $worker=Join-Path $base 'worker.ps1'
    [IO.File]::WriteAllText($worker,$body.Replace('__BASE__',$base).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
    $stdoutPath=Join-Path $base 'worker-stdout.txt'
    $stderrPath=Join-Path $base 'worker-stderr.txt'
    $standard=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $worker)) -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -PassThru
    # Hold the process handle while it is alive; a PID-only Process object
    # cannot reliably reopen an already-exited child for its exit status.
    $standardHandle=$standard.Handle
    if(-not $standard.WaitForExit(240000)){throw 'standard fixture deadline expired'}
    $standard.WaitForExit()
    $actualExitCode=$standard.ExitCode
    $reportLines=@(Get-Content -LiteralPath (Join-Path $base 'report.txt'))
    $reportLines | Write-Host
    foreach($stream in @($stdoutPath,$stderrPath)){
        if(Test-Path -LiteralPath $stream){
            $lines=@(Get-Content -LiteralPath $stream)
            if($lines.Count){Write-Host ('WORKER OUTPUT '+(Split-Path -Leaf $stream)); $lines | Write-Host}
        }
    }
    Write-Host ("WORKER PID {0}; exited={1}; exit code={2}" -f $standard.Id,$standard.HasExited,$actualExitCode)
    Check ($reportLines -ccontains 'COMPLETE all ordinary-account checks and cleanup passed') 'explicit successful child completion'
    Check ($reportLines -ccontains 'REQUESTED EXIT CODE 0') 'child requested zero exit'
    Check ($standard.HasExited -and $null -ne $actualExitCode -and $actualExitCode -eq 0) 'standard account online installer regression'
} catch {$failure=$_.Exception.Message}
finally {
    if($fixtureProcess -and -not $fixtureProcess.HasExited){Stop-Process -Id $fixtureProcess.Id -Force;[void]$fixtureProcess.WaitForExit(10000)}
    if($standard -and -not $standard.HasExited){Stop-Process -Id $standard.Id -Force;[void]$standard.WaitForExit(10000)}
    if($sid){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction SilentlyContinue
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue
        Check (-not(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue)) 'disposable account removed'
        Check (-not(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")) 'disposable profile removed'
    }
    if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force}
}
if($failure){throw $failure}
