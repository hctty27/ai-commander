param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-os-user-cli-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$account=$null; $child=$null; $mockProc=$null
try {
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
    $account=New-LocalUser -Name $userName -Password $pw -AccountNeverExpires -Description 'Disposable AI Commander CLI proof'
    $sid=$account.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})) { Add-LocalGroupMember -Group $users.Name -Member $account }
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if (Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid}) { throw 'unexpected administrator membership' }
    $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$pw)
    $pw=$null
    New-Item -ItemType Directory -Path $fixture | Out-Null
    & icacls.exe $fixture /grant "*${sid}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'fixture ACL grant failed' }
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Agent) -Destination (Join-Path $fixture 'agent.exe')
    $mockDir=Join-Path $fixture 'mock'
    New-Item -ItemType Directory -Path $mockDir | Out-Null
    $python=(Get-Command python).Source
    $mockScript=(Resolve-Path -LiteralPath 'tests/os_user_pair_mock.py').Path
    $mockArgs=@(('"{0}"' -f $mockScript),('"{0}"' -f $mockDir))
    $mockArgs+= 'verify'
    $mockProc=Start-Process -FilePath $python -ArgumentList $mockArgs -PassThru
    $null=$mockProc.Handle
    $until=[DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path -LiteralPath (Join-Path $mockDir 'ready.json'))) {
        if ($mockProc.HasExited -or [DateTime]::UtcNow -ge $until) { throw 'synthetic relay failed to start' }
        Start-Sleep -Milliseconds 100
    }
    $ready=Get-Content -LiteralPath (Join-Path $mockDir 'ready.json') -Raw|ConvertFrom-Json
    $origin=([Uri]$ready.origin).GetLeftPart([UriPartial]::Authority)
    if($origin -cnotmatch '^http://127\.0\.0\.1:[0-9]+$'){throw 'fixture requires exact loopback origin'}
    $utf8=[Text.UTF8Encoding]::new($false)
    $pkg=Join-Path $fixture 'package';New-Item -ItemType Directory -Path $pkg|Out-Null
    Copy-Item -LiteralPath (Join-Path $fixture 'agent.exe') -Destination (Join-Path $pkg 'agent.exe')
    foreach($leaf in @('windows-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md')){[IO.File]::WriteAllText((Join-Path $pkg $leaf),'SYNTHETIC NOT A RELEASE',$utf8)}
    $sourceCommit='7b37cac8d9d1ceed81b4c653cee6d66f16b08dc0'  # synthetic source fixture label; not a release assertion
    [IO.File]::WriteAllLines((Join-Path $pkg 'BUILD-INFO.txt'),@("source_commit=$sourceCommit",'windows_unattended_reboot_verified=false'),$utf8)
    $manifest=@(Get-ChildItem -LiteralPath $pkg -File|Sort-Object Name|ForEach-Object {((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())+' *'+$_.Name})
    [IO.File]::WriteAllLines((Join-Path $pkg 'SHA256SUMS'),$manifest,$utf8)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip=Join-Path $fixture 'synthetic.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$zip)
    $archiveHash=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    $agentHash=(Get-FileHash -LiteralPath (Join-Path $pkg 'agent.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    $archiveLength=(Get-Item -LiteralPath $zip).Length;$agentLength=(Get-Item -LiteralPath (Join-Path $pkg 'agent.exe')).Length
    $raw=[IO.File]::ReadAllText((Resolve-Path 'scripts/install-remote-windows-os-user-candidate.ps1').Path)
    $row=@'
@{ Version='v0.1.0-preview.999'; ArchiveSha='__ARCHIVE__'; ArchiveLength=__ARCHIVE_LEN__; AgentSha='__AGENT__'; AgentLength=__AGENT_LEN__; Source='__SOURCE__'; DormantOsUser=$true; PackageUrl='https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.999/ai-commander-v0.1.0-preview.999-windows-x64-agent.zip'; Relay='__RELAY__' }
'@
    $row=$row.Replace('__ARCHIVE__',$archiveHash).Replace('__ARCHIVE_LEN__',[string]$archiveLength).Replace('__AGENT__',$agentHash).Replace('__AGENT_LEN__',[string]$agentLength).Replace('__SOURCE__',$sourceCommit).Replace('__RELAY__',$origin)
    $https='$relayUri.Scheme -cne ''https'''
    foreach($marker in @('$approved = $null',$https,'$name=[Environment]::MachineName')){
        if(([regex]::Matches($raw,[regex]::Escape($marker))).Count -ne 1){throw 'unexpected fixture code boundary'}
    }
    # Synthetic approved row and loopback-only native mock; real product gate,
    # HTTPS restriction, and machine-name default remain unchanged.
    $testScript=$raw.Replace('$approved = $null',('$approved = '+$row)).Replace($https,'$relayUri.Scheme -cne ''http'' -or $relayUri.Host -cne ''127.0.0.1''').Replace('$name=[Environment]::MachineName','$name=''good''')
    [IO.File]::WriteAllText((Join-Path $fixture 'unapproved.ps1'),$raw,$utf8)
    [IO.File]::WriteAllText((Join-Path $fixture 'approved.ps1'),$testScript,$utf8)
    [IO.File]::WriteAllText((Join-Path $fixture 'bad.ps1'),$testScript.Replace($archiveHash,('0'*64)),$utf8)
    $body=@'
$ErrorActionPreference='Stop'
$lab='__FIXTURE__'
$sid='__SID__'
$agentHash='__AGENT_HASH__'
$id=[Security.Principal.WindowsIdentity]::GetCurrent();$principal=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -cne $sid -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or @($id.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -gt 0){throw 'not exact standard token'}
$report=Join-Path $lab 'report.txt'
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Add-Content -LiteralPath $report -Value ('PASS '+$label)}
function Digest([string]$path){$sha=[Security.Cryptography.SHA256]::Create();try{$s=[IO.File]::OpenRead($path);try{return [BitConverter]::ToString($sha.ComputeHash($s)).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}}finally{$sha.Dispose()}}
$global:Downloads=0;$global:Answers=[Collections.Generic.Queue[string]]::new()
function Read-Host{
    param([string]$Prompt,[switch]$AsSecureString)
    if($AsSecureString -or $Prompt -cne 'Type INSTALL to authorize this local scope and intended startup' -or $global:Answers.Count -ne 1){throw 'unexpected local prompt: '+$Prompt}
    return $global:Answers.Dequeue()
}
function Invoke-WebRequest{
    param([string]$Uri,[switch]$UseBasicParsing,[string]$OutFile,[int]$TimeoutSec,[int]$MaximumRedirection)
    if($Uri -cne 'https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.999/ai-commander-v0.1.0-preview.999-windows-x64-agent.zip' -or -not $UseBasicParsing -or $TimeoutSec -ne 120 -or $MaximumRedirection -ne 5 -or (Test-Path -LiteralPath $OutFile)){throw 'fixture mock package request refused'}
    $global:Downloads++
    Copy-Item -LiteralPath (Join-Path $lab 'synthetic.zip') -Destination $OutFile
}
function Run([string]$leaf,[string]$answer,[bool]$ok,[string]$marker){
    $global:Answers.Clear();if($answer){$global:Answers.Enqueue($answer)}
    $out='';$failure=$null
    try{$out=(& (Join-Path $lab $leaf) 6>&1|Out-String)}catch{$failure=$_.Exception.Message}
    Add-Content -LiteralPath $report -Value (('SETUP '+$out+' '+$failure)-replace '[A-Za-z0-9_-]{40,}','[redacted]')
    Check (($null -eq $failure) -eq $ok -and $global:Answers.Count -eq 0 -and ($out+' '+$failure).Contains($marker)) ('exact dormant boundary '+$marker)
}
$prefix=$null;$failed=$false
try{
    $profile=[Environment]::GetFolderPath('UserProfile')
    Check ((Split-Path -Leaf $profile) -ieq $id.Name.Split('\')[-1] -and (Test-Path -LiteralPath $profile -PathType Container)) 'actual known personal standard profile'
    $ownLocal=Join-Path $profile 'AppData\Local'
    foreach($dir in @((Join-Path $profile 'AppData'),$ownLocal)){if(-not(Test-Path -LiteralPath $dir)){New-Item -ItemType Directory -Path $dir|Out-Null}}
    Check ([Environment]::GetFolderPath('LocalApplicationData') -ieq $ownLocal) 'known local app data'
    $prefix=Join-Path $ownLocal 'ai-commander'
    Run 'unapproved.ps1' '' $false 'No independently approved Windows OS-user package'
    Run 'approved.ps1' 'CANCEL' $false 'Cancelled; nothing installed.'
    Check ($global:Downloads -eq 0 -and -not(Test-Path -LiteralPath $prefix)) 'unapproved and cancel never download or install'
    Run 'bad.ps1' 'INSTALL' $false 'Approved package checksum mismatch'
    Check ($global:Downloads -eq 1 -and -not(Test-Path -LiteralPath $prefix)) 'bad archive never installs'
    Run 'approved.ps1' 'INSTALL' $true 'Dormant grant verified. The device remains inactive.'
    $launch=Join-Path $prefix 'launch.json';$installed=Join-Path $prefix 'agent.exe';$paired=Join-Path $prefix 'os-user-pair.json'
    Check ($global:Downloads -eq 2 -and (Digest $installed) -ceq $agentHash -and (Test-Path -LiteralPath $paired) -and -not(Test-Path -LiteralPath (Join-Path $prefix 'state'))) 'native image, actual dormant pair and no active state'
    $cfg=[IO.File]::ReadAllText($launch)|ConvertFrom-Json
    Check ($cfg.version -eq 3 -and $cfg.os_user_grant.consent_subject -ceq ('sid:'+$sid) -and $cfg.os_user_grant.access_mode -ceq 'os-user' -and -not $cfg.allow_write -and $cfg.commands.Count -eq 0) 'exact actual native v3 local SID no legacy grants'
    $lh=Digest $launch;$ph=Digest $paired
    Run 'approved.ps1' '' $false 'Existing installation retained unchanged'
    Check ($global:Downloads -eq 2 -and (Digest $launch) -ceq $lh -and (Digest $paired) -ceq $ph -and (Digest $installed) -ceq $agentHash) 'repeat non-mutating and no download or pairing'
    Check (@(Get-ChildItem -LiteralPath $ownLocal -Filter 'aic-os-user-download-*' -Force).Count -eq 0) 'no stray package staging'
}catch{Add-Content -LiteralPath $report -Value ('FAIL '+($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'));$failed=$true}
finally{
    if($prefix -and (Test-Path -LiteralPath $prefix)){try{Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop}catch{$failed=$true}}
    if(-not $failed){Add-Content -LiteralPath $report -Value 'PASS exact ordinary owner cleanup'}
}
if($failed){exit 1};exit 0
'@
    $script=Join-Path $fixture 'proof.ps1'
    [IO.File]::WriteAllText($script,$body.Replace('__SID__',$sid).Replace('__FIXTURE__',$fixture).Replace('__AGENT_HASH__',$agentHash),[Text.UTF8Encoding]::new($true))
    foreach($path in @($script,(Join-Path $fixture 'approved.ps1'),(Join-Path $fixture 'unapproved.ps1'),(Join-Path $fixture 'bad.ps1'))){
        $tokens=$null;$errors=$null
        [Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)|Out-Null
        if($errors.Count){throw ($errors|Out-String)}
    }
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -PassThru
    $null=$child.Handle
    if(-not $child.WaitForExit(180000)){throw 'standard dormant setup deadline'}
    $child.WaitForExit()
    $lines=@(Get-Content -LiteralPath (Join-Path $fixture 'report.txt'));$lines|Write-Output
    if($null -eq $child.ExitCode -or $child.ExitCode -ne 0 -or $lines -cnotcontains 'PASS exact ordinary owner cleanup'){throw 'standard dormant setup failed'}
    $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json
    if($stats.unexpected -ne 0 -or $stats.start.good -ne 1 -or $stats.poll.good -ne 2 -or @($stats.verify).Count -ne 1 -or $stats.verify[0].name -cne 'good' -or $stats.verify[0].hello -ne 1 -or $stats.verify[0].confirm -ne 1){throw 'unexpected actual dormant mock pair/verify counts'}
    Write-Output 'PASS one dormant pair/verify exchange, no device tool dispatch'
} finally {
    if ($mockProc -and -not $mockProc.HasExited) { $mockProc.Kill(); $mockProc.WaitForExit(5000) | Out-Null }
    if ($child -and -not $child.HasExited) { $child.Kill(); $child.WaitForExit(5000) | Out-Null }
    if ($account) {
        $sid=$account.SID.Value
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid))
        if (Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) { throw 'synthetic account retained' }
        if (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'") { throw 'synthetic profile retained' }
    }
    if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
}
