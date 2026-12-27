# Actual public v0.1.0 Windows package proof; no real device pairing, UAC or scheduler.
param([Parameter(Mandatory=$true)][string]$Installer,[Parameter(Mandatory=$true)][string]$PreviewInstaller)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'Disposable hosted CI runner required'}
$installerPath=(Resolve-Path -LiteralPath $Installer).Path
$previewPath=(Resolve-Path -LiteralPath $PreviewInstaller).Path
$rawPin='b98d9d5d4f6756d36ee38d1041c9b791b79a8ea304a5b1d82256237e644c18cd'
$wrapperPin='bffba6008a6949a7b59b24994a450a061e39ed81220829611516000ebda2b9aa'
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ('aic-published-'+$nonce)
$name='aic'+$nonce.Substring(0,12)
$sid=$null;$cred=$null;$standard=$null;$failure=$null
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Write-Output "PASS $label"}
try{
    Check ((Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $rawPin) 'exact active Windows raw source pin'
    New-Item -ItemType Directory -Path $base | Out-Null
    Copy-Item -LiteralPath $installerPath -Destination (Join-Path $base 'current.ps1')
    Copy-Item -LiteralPath $previewPath -Destination (Join-Path $base 'preview.ps1')
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $raw=[IO.File]::ReadAllText($installerPath,$utf8)
    # Construct the exact served LF wrapper; no checkout newline conversion.
    $wrapper='& {'+[char]10+$raw+[char]10+'}'+[char]10
    [IO.File]::WriteAllText((Join-Path $base 'wrapper.ps1'),$wrapper,$utf8)
    Check ((Get-FileHash -LiteralPath (Join-Path $base 'wrapper.ps1') -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $wrapperPin) 'exact zero-argument alias text pin'
    $random=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try {$rng.GetBytes($random)}finally{$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $name -Password $secure -Description 'Disposable AI Commander published package proof' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $local}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Check (-not(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid})) 'disposable standard account'
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$name",$secure);$secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture ACL grant failed'}
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$sid='__SID__'
$report=Join-Path $base 'report.txt'
$prefix=Join-Path $base 'formal'
$legacy=Join-Path $base 'legacy'
$one=Join-Path $base 'primary'
$two=Join-Path $base 'secondary'
$three=Join-Path $base 'readonly'
$oldRoot=Join-Path $base 'old-root'
$local=Join-Path $base 'local-appdata'
$current=Join-Path $base 'current.ps1';$preview=Join-Path $base 'preview.ps1'
$archiveHash='344acbb52999e7de7498b78eadec93d46ac7478cf4ae6ccc0fbae17ad5b07673'
$agentHash='8fa950cc0c5d2068d21aa393f8e2b39fa301ac389a81d0c7ca06248e59f00056'
$helperHash='acfced3b76d2d09e76cd2ccb12cf499a4a4ff5ce5a44ee88d581c2c388640461'
$oldHash='4d1c45ff7bcd1b602fb86aa7b4e88c41bad83d20f63ce01698e89581e4d99b7f'
$failed=$false
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Add-Content -LiteralPath $report -Value "PASS $label"}
function Digest([string]$file){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$stream=[IO.File]::OpenRead($file);try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose()}}finally{$sha.Dispose()}
}
function StreamDigest($entry){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$stream=$entry.Open();try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose()}}finally{$sha.Dispose()}
}
function Require-Acl([string]$path,[int]$mask){
    $acl=[IO.File]::GetAccessControl($path);$rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $sid -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq $sid -and $rules[0].AccessControlType -eq 'Allow' -and -not $rules[0].IsInherited -and [int]$rules[0].FileSystemRights -eq $mask) ('actual protected owner-only ACL on '+[IO.Path]::GetFileName($path))
}
function Read-Host {
    param([string]$Prompt,[switch]$AsSecureString)
    if($AsSecureString -or $null -eq $global:PublishedAnswers -or $global:PublishedAnswers.Count -eq 0){throw 'unexpected prompt; no real password/UAC allowed'}
    $answer=$global:PublishedAnswers.Dequeue()
    if($Prompt -cne $answer[0]){throw ('unexpected local consent prompt: '+$Prompt)}
    return $answer[1]
}
function Set-Answers([object[]]$Items){
    $global:PublishedAnswers=[Collections.Generic.Queue[object]]::new()
    foreach($item in $Items){$global:PublishedAnswers.Enqueue($item)}
}
function Checked-Run([scriptblock]$Run,[object[]]$Answers,[bool]$Ok,[string]$Expected){
    Set-Answers $Answers
    $output='';$failure=$null
    try{$output=(& $Run 6>&1|Out-String)}catch{$failure=$_.Exception.Message}
    $remain=$global:PublishedAnswers.Count;$global:PublishedAnswers=$null
    Add-Content -LiteralPath $report -Value (('INSTALLER '+$output+' '+$failure) -replace '[A-Za-z0-9_-]{40,}','[redacted]')
    Check ($remain -eq 0 -and (($null -eq $failure) -eq $Ok) -and ($output+' '+$failure).Contains($Expected)) ('exact local consent and result: '+$Expected)
}
try{
    $id=[Security.Principal.WindowsIdentity]::GetCurrent();$p=[Security.Principal.WindowsPrincipal]::new($id)
    Check ($id.User.Value -eq $sid -and -not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and @($id.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -eq 0) 'actual ordinary PS5 token'
    foreach($dir in @($one,$two,$three,$oldRoot,$local)){New-Item -ItemType Directory -Path $dir|Out-Null}
    $env:LOCALAPPDATA=$local;$env:TEMP=$local;$env:TMP=$local
    Check ((Get-Command Invoke-WebRequest).CommandType -eq 'Cmdlet' -and (Get-Command Invoke-RestMethod).CommandType -eq 'Cmdlet') 'actual PowerShell HTTPS cmdlets, no adapter'
    $zip=Join-Path $base 'verified.zip'
    Invoke-WebRequest -Uri 'https://github.com/hctty27/ai-commander/releases/download/v0.1.0/ai-commander-v0.1.0-windows-x64-agent.zip' -UseBasicParsing -OutFile $zip -TimeoutSec 120 -MaximumRedirection 5
    Check ((Get-Item -LiteralPath $zip).Length -eq 4126914 -and (Digest $zip) -ceq $archiveHash) 'actual public GitHub Windows archive exact approved bytes'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::OpenRead($zip)
    try{
        $expected=@('agent.exe','windows-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS')
        Check ($archive.Entries.Count -eq 7 -and @($archive.Entries|Where-Object {$_.FullName -cnotin $expected}).Count -eq 0 -and @($archive.Entries.FullName|Sort-Object -Unique).Count -eq 7) 'actual public archive exactly seven approved members'
        $agent=$archive.GetEntry('agent.exe');$helper=$archive.GetEntry('windows-boot-task.ps1')
        Check ($agent.Length -eq 9935872 -and (StreamDigest $agent) -ceq $agentHash -and $helper.Length -eq 15089 -and (StreamDigest $helper) -ceq $helperHash) 'actual public native executable and exact reviewed Windows boot helper pins'
    }finally{$archive.Dispose()}
    Remove-Item -LiteralPath $zip -Force
    $raw=[IO.File]::ReadAllText($current)
    Check ($raw.Contains("Version='v0.1.0'; Sha='$agentHash'; Cas="+ '$true; Boot=$true; MultiRoot=$true') -and $raw.Contains("$helperHash")) 'exact active formal catalog declares persistent and multiroot support'
    # Test actual alias text through Invoke-Expression, but stop at the
    # explicit BOOT prompt. Never contact the production relay or start a task.
    $wrapper=[IO.File]::ReadAllText((Join-Path $base 'wrapper.ps1'))
    $cancel=Join-Path $base 'cancelled-default'
    $defaultPrefix=Join-Path $local 'ai-commander'
    Checked-Run {Invoke-Expression $wrapper} @(
        ,@('Authorized absolute directory (no default)',$one)
        ,@("Installation prefix [$defaultPrefix] (must be outside the authorized root)",$cancel)
        ,@('Type WRITE to approve writes in the primary directory (Enter keeps read-only)','')
        ,@('Exact local command approval: type REVIEW, DIRECT, or Enter for no more commands','')
        ,@('Additional directory: type READ, WRITE, or Enter for no more directories','')
        ,@('Type BOOT to choose background startup after pairing','CANCEL')
    ) $false 'Cancelled; nothing changed.'
    Check (-not(Test-Path -LiteralPath $cancel) -and -not(Test-Path -LiteralPath $defaultPrefix)) 'actual default alias reaches explicit BOOT consent with no state mutation'
    # Actual product IWR route, without -PackageFile or any TLS adapter:
    # stop after native installation to avoid real production credentials.
    Checked-Run {& $current -Root $one -Prefix $prefix -Name 'synthetic-formal' -InstallOnly -AllowWrite -AdditionalReadRoot @($three) -AdditionalWriteRoot @($two) -AllowCommand @('echo synthetic')} @(,@('Type INSTALL to continue','INSTALL')) $true 'Installed verified agent'
    $installed=Join-Path $prefix 'agent.exe';$launch=Join-Path $prefix 'launch.json'
    $receipt=[IO.File]::ReadAllText($launch);$cfg=$receipt|ConvertFrom-Json
    Check ((Digest $installed) -ceq $agentHash -and $cfg.version -eq 2 -and $cfg.name -ceq 'synthetic-formal' -and $cfg.root -ieq ('\\?\'+$one) -and $cfg.allow_write -eq $true -and $cfg.additional_roots.Count -eq 2 -and $cfg.additional_roots[0].path -ieq ('\\?\'+$three) -and -not $cfg.additional_roots[0].writable -and $cfg.additional_roots[1].path -ieq ('\\?\'+$two) -and $cfg.additional_roots[1].writable -and $cfg.commands.Count -eq 1 -and $cfg.commands[0] -ceq 'echo synthetic') 'actual published native v2 exact selected policy'
    Require-Acl $launch 0x13019f
    Check (-not(Test-Path -LiteralPath (Join-Path $prefix 'state\credential.json'))) 'actual install-only proof did not pair or start a device'
    Checked-Run {& $current -Prefix $prefix} @() $true 'already up to date. Nothing changed.'
    Checked-Run {& $current -Prefix $prefix -AdditionalWriteRoot @($three)} @() $false 'Existing local authorization is retained'
    Check ((Digest $installed) -ceq $agentHash -and [IO.File]::ReadAllText($launch) -ceq $receipt) 'actual published same-version and widening refusal non-mutating'
    Checked-Run {& $preview -Root $oldRoot -Prefix $legacy -Name 'synthetic-preview' -InstallOnly} @(,@('Type INSTALL to continue','INSTALL')) $true 'Installed'
    $oldExe=Join-Path $legacy 'agent.exe';$oldLaunch=Join-Path $legacy 'launch.json';$oldText=[IO.File]::ReadAllText($oldLaunch)
    Check ((Digest $oldExe) -ceq $oldHash -and ($oldText|ConvertFrom-Json).version -eq 1) 'actual immutable preview native installation'
    $credential=Join-Path $legacy 'state\credential.json'
    $owner=[Security.Principal.SecurityIdentifier]::new($sid);$acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($owner);$acl.SetAccessRuleProtection($true,$false)
    $rights=[Security.AccessControl.FileSystemRights]0x13019f
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,$rights,[Security.AccessControl.AccessControlType]::Allow))
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes('{"relay":"https://ai-commander.hcsi.cc/","device_id":"00000000-0000-4000-8000-000000000001","device_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}')
    $fs=[IO.FileStream]::new($credential,[IO.FileMode]::CreateNew,$rights,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$acl)
    try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)}finally{$fs.Dispose()}
    $saved=Digest $credential
    Checked-Run {& $current -Prefix $legacy} @(,@('Type UPGRADE to continue','CANCEL')) $false 'Cancelled; nothing changed.'
    Check ((Digest $oldExe) -ceq $oldHash -and (Digest $credential) -ceq $saved -and [IO.File]::ReadAllText($oldLaunch) -ceq $oldText) 'actual release upgrade cancellation preserves preview installation'
    Checked-Run {& $current -Prefix $legacy} @(,@('Type UPGRADE to continue','UPGRADE')) $true 'Pairing and local policy retained'
    Check ((Digest $oldExe) -ceq $agentHash -and (Digest $credential) -ceq $saved -and [IO.File]::ReadAllText($oldLaunch) -ceq $oldText.Replace($oldHash,$agentHash) -and -not(Test-Path -LiteralPath (Join-Path $legacy '.upgrade.json'))) 'actual published preview to stable native upgrade retains exact old policy bytes and synthetic pairing'
    Require-Acl $credential 0x13019f
    Checked-Run {& $current -Prefix $legacy} @() $true 'already up to date. Nothing changed.'
    Check (@(Get-ChildItem -LiteralPath $local -Filter 'aic-download-*' -Force).Count -eq 0) 'no stray actual package staging'
}catch{
    Add-Content -LiteralPath $report -Value ('FAIL '+($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'));$failed=$true
}finally{
    foreach($dir in @($prefix,$legacy)){if(Test-Path -LiteralPath $dir){try{Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop}catch{$failed=$true;Add-Content -LiteralPath $report -Value 'FAIL standard-owner cleanup'}}}
    if(-not $failed -and -not(Test-Path -LiteralPath $prefix) -and -not(Test-Path -LiteralPath $legacy)){Add-Content -LiteralPath $report -Value 'PASS exact ordinary owner cleanup'}
}
if($failed){exit 1};exit 0
'@
    $worker=Join-Path $base 'worker.ps1'
    [IO.File]::WriteAllText($worker,$body.Replace('__BASE__',$base).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
    $standard=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $worker)) -PassThru
    $null=$standard.Handle
    if(-not $standard.WaitForExit(600000)){throw 'actual standard worker deadline'}
    $standard.WaitForExit()
    $lines=Get-Content -LiteralPath (Join-Path $base 'report.txt');$lines|Write-Output
    Check ($null -ne $standard.ExitCode -and $standard.ExitCode -eq 0 -and $lines -ccontains 'PASS exact ordinary owner cleanup') 'actual standard worker exit and owner cleanup'
}catch{$failure=$_.Exception.Message}
finally{
    if($standard -and -not $standard.HasExited){Stop-Process -Id $standard.Id -Force;[void]$standard.WaitForExit(10000)}
    if($sid){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"|Remove-CimInstance -ErrorAction SilentlyContinue
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue
        Check (-not(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue)) 'disposable account removed'
        Check (-not(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")) 'disposable profile removed'
    }
    if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop}
    Check (-not(Test-Path -LiteralPath $base)) 'synthetic fixture removed'
}
if($failure){throw $failure}
