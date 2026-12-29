# Future-only Windows OS-user one-click lifecycle. Never serve until exact package and actual lifecycle proof approved.
[CmdletBinding()]
param([switch]$ForegroundOnly)
$ErrorActionPreference='Stop'
# A future immutable reviewed package row may replace this exact null only
# after release approval. No CLI/environment override or latest lookup exists.
# The current v0.1.0 artifact and every previously published route are unchanged.
$approved = @{
    Version='v0.2.0'
    Source='179445ec4c9b3bb958b9bde9dd00a4b1e4a14705'
    PackageUrl='https://github.com/hctty27/ai-commander/releases/download/v0.2.0/ai-commander-v0.2.0-windows-x64-agent.zip'
    ArchiveLength=4432722
    ArchiveSha='0e5696950d63a7b61e87ff33d0fadd7ca5353c2f93231dde89dd8f240aa84842'
    AgentLength=10805760
    AgentSha='0660218a32f72a7db08bac8310797d0cf19bb41c3b734fa6ee3d993c6389d01d'
    OsUserBootHelperSha='3fd1f4e3bf36e2baf3fb8e89649c97ed2b9e605bdc455ce3ae0b94a50884904d'
    Relay='https://ai-commander.hcsi.cc'
    DormantOsUser=$true
    ActiveForeground=$true
    BootLifecycle=$true
}
if($null -eq $approved){throw 'No independently approved Windows OS-user lifecycle package. No prompt, download, installation, pairing or startup was attempted.'}
# Default one-click is actual persistent same-account startup, not a
# foreground fallback. Capability pins are set only after real verification.
if(-not $ForegroundOnly -and ($approved.BootLifecycle -ne $true -or $approved.OsUserBootHelperSha -cnotmatch '^[a-f0-9]{64}$')){throw 'Verified automatic Windows OS-user startup is not available for this approved package. No prompt, download, installation, pairing or startup was attempted.'}
if($approved.ActiveForeground -ne $true){throw 'This exact approved package has no independently verified active OS-user foreground capability. Nothing was changed.'}
if($approved.Version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$' -or $approved.ArchiveSha -cnotmatch '^[a-f0-9]{64}$' -or $approved.AgentSha -cnotmatch '^[a-f0-9]{64}$' -or $approved.Source -cnotmatch '^[a-f0-9]{40}$' -or $approved.ArchiveLength -le 0 -or $approved.ArchiveLength -gt 512MB -or $approved.AgentLength -le 0 -or $approved.AgentLength -gt 512MB -or $approved.DormantOsUser -ne $true){throw 'Invalid independently approved dormant package row.'}
$expectedUrl='https://github.com/hctty27/ai-commander/releases/download/'+$approved.Version+'/ai-commander-'+$approved.Version+'-windows-x64-agent.zip'
if($approved.PackageUrl -cne $expectedUrl){throw 'Approved archive URL does not match exact immutable version.'}
$relayUri=[Uri]$approved.Relay
if(-not $relayUri.IsAbsoluteUri -or $relayUri.Scheme -cne 'https' -or $relayUri.UserInfo -or $relayUri.Query -or $relayUri.Fragment -or $relayUri.AbsolutePath -cne '/' -or $approved.Relay -cne $relayUri.GetLeftPart([UriPartial]::Authority)){throw 'Invalid exact approved HTTPS relay origin.'}
if($env:OS -ne 'Windows_NT' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or -not [Environment]::Is64BitProcess){throw 'Use native x64 Windows PowerShell under the intended ordinary account.'}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($id)
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or @($id.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -gt 0 -or $id.User.Value -in @('S-1-5-18','S-1-5-19','S-1-5-20')){throw 'Use the intended ordinary non-administrator Windows account. No elevation is needed.'}
if(-not $ForegroundOnly -and $id.Name.Split('\')[0] -ine [Environment]::MachineName){throw 'Automatic startup requires the exact enabled local ordinary Windows account; no account will be created or elevated.'}
function FixedPath([string]$path){
    if([string]::IsNullOrWhiteSpace($path) -or $path -cnotmatch '^[A-Za-z]:\\[^\\]' -or $path.Contains('%') -or $path.Substring(2).Contains(':')){throw 'Expected ordinary absolute fixed local drive directory.'}
    $full=[IO.Path]::GetFullPath($path).TrimEnd('\')
    if($full.Length -le 3 -or $full -ine $path.TrimEnd('\')){throw 'Expected exact ordinary absolute directory.'}
    $drive=[IO.DriveInfo]::new($full.Substring(0,3))
    if($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS'){throw 'Fixed local NTFS installation required.'}
    $cursor=$full
    while($cursor){
        $item=Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if($item -and (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))){throw 'Installation path cannot contain a reparse point or file.'}
        $cursor=[IO.Path]::GetDirectoryName($cursor)
    }
    return $full
}
function Digest([string]$file){
    $hash=[Security.Cryptography.SHA256]::Create()
    try{$stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{return [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose()}}finally{$hash.Dispose()}
}
function PrivateFile([string]$file,[long]$max){
    $item=Get-Item -LiteralPath $file -Force
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt $max){throw 'Expected bounded ordinary installed metadata.'}
    $acl=[IO.File]::GetAccessControl($file)
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $id.User.Value -or -not $acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -cne $id.User.Value -or $rules[0].AccessControlType -ne 'Allow' -or $rules[0].IsInherited -or [int]$rules[0].FileSystemRights -ne 0x13019f){throw 'Installed metadata is not protected for the exact current ordinary account.'}
}
function ReadLaunch([string]$path){
    PrivateFile $path 2MB
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($stream.Length -gt 2MB){throw 'Installed receipt exceeds bound.'}
        $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false)
        try{return ($reader.ReadToEnd()|ConvertFrom-Json -ErrorAction Stop)}finally{$reader.Dispose()}
    }finally{$stream.Dispose()}
}
# The known Windows profile comes from the actual token, not inherited env.
$cwd=FixedPath ([Environment]::GetFolderPath('UserProfile'))
$local=FixedPath ([Environment]::GetFolderPath('LocalApplicationData'))
if(-not(Test-Path -LiteralPath $cwd -PathType Container) -or -not(Test-Path -LiteralPath $local -PathType Container) -or -not $local.StartsWith($cwd+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Known local application data is unavailable for this ordinary account.'}
$prefix=FixedPath (Join-Path $local 'ai-commander')
$name=[Environment]::MachineName
if([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 64 -or $name -match '[\x00-\x1f\x7f]'){throw 'Invalid local device name.'}
function AssertLocalV3([string]$path,[string]$ExpectedName){
    $config=ReadLaunch $path
    $grant=$config.os_user_grant
    $canonicalCwd='\\?\'+$cwd
    if($config.version -ne 3 -or $config.sha256 -cne $approved.AgentSha -or $config.root -ine $canonicalCwd -or $config.relay -cne ($approved.Relay+'/') -or ($ExpectedName -and $config.name -cne $ExpectedName) -or [string]::IsNullOrWhiteSpace($config.name) -or $config.allow_write -isnot [bool] -or $config.allow_write -ne $false -or $config.commands -isnot [Array] -or @($config.commands).Count -ne 0 -or ($config.PSObject.Properties['review_commands'] -and @($config.review_commands).Count -ne 0) -or ($config.PSObject.Properties['additional_roots'] -and @($config.additional_roots).Count -ne 0) -or $config.allow_remote_https -ne $true -or $null -eq $grant -or @($grant.PSObject.Properties).Count -ne 5 -or $grant.access_mode -cne 'os-user' -or $grant.consent_version -ne 1 -or $grant.consent_subject -cne ('sid:'+$id.User.Value) -or $grant.cwd -ine $canonicalCwd -or $grant.relay_origin -cne $approved.Relay){throw 'Native dormant receipt differs from exact local consent; nothing changed.'}
    return $config
}
if(Test-Path -LiteralPath $prefix){
    $installed=Join-Path $prefix 'agent.exe';$launch=Join-Path $prefix 'launch.json'
    if(-not(Test-Path -LiteralPath $installed -PathType Leaf) -or (Digest $installed) -cne $approved.AgentSha){throw 'Existing installation retained unchanged. This candidate has no verified upgrade/migration path for the existing artifact. Use the separately verified scoped update path.'}
    $null=AssertLocalV3 $launch ''
    Write-Host "AI Commander $($approved.Version) exact OS-user image and local receipt already installed. Nothing changed. Existing pairing/runtime/startup state was not revalidated or started."
    return
}
Write-Host "AI Commander $($approved.Version) - Windows x64"
Write-Host "Account: $($id.Name)"
Write-Host "Device: $name"
Write-Host "Installation: $prefix"
Write-Host 'This setup requests full file and terminal authority of this current Windows account, subject to its actual OS permissions and ChatGPT action authorization; not Administrator or SYSTEM. No individual directory or command lists.'
if($ForegroundOnly){
    Write-Host 'Explicit foreground mode only. No background task will be registered. ChatGPT action authorization remains separate.'
    $consentPrompt='Type INSTALL to authorize this local scope and foreground session'
}else{
    Write-Host 'After pairing and the verified native ready-and-stopped check, Windows will ask for the necessary OS administrator authorization and this ordinary local account password to register its LeastPrivilege startup task. No administrator/SYSTEM agent or hidden account-rights grant.'
    $consentPrompt='Type INSTALL to authorize this local scope and automatic startup'
}
if((Read-Host $consentPrompt) -cne 'INSTALL'){throw 'Cancelled; nothing installed.'}
$stage=Join-Path $local ('aic-os-user-download-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -ErrorAction Stop|Out-Null
try{
    $zip=Join-Path $stage 'package.zip'
    Invoke-WebRequest -Uri $approved.PackageUrl -UseBasicParsing -OutFile $zip -TimeoutSec 120 -MaximumRedirection 5
    if((Get-Item -LiteralPath $zip).Length -ne $approved.ArchiveLength -or (Digest $zip) -cne $approved.ArchiveSha){throw 'Approved package checksum mismatch; nothing installed.'}
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $expected=@('agent.exe','windows-boot-task.ps1','windows-os-user-boot-task.ps1','windows-device-install.md','LICENSE','PREVIEW-NOTES.md','BUILD-INFO.txt','SHA256SUMS')
    $archive=[IO.Compression.ZipFile]::OpenRead($zip)
    try{
        if($archive.Entries.Count -ne $expected.Count){throw 'Unexpected approved package entry count.'}
        $seen=@{}
        foreach($entry in $archive.Entries){
            $leaf=$entry.FullName
            if($leaf -cnotin $expected -or $seen.ContainsKey($leaf) -or $entry.Length -lt 1 -or $entry.Length -gt 512MB -or $entry.Name -cne $leaf -or (($entry.ExternalAttributes -shr 16) -band 0xf000) -in @(0x4000,0xa000)){throw 'Unexpected unsafe package member.'}
            $seen[$leaf]=$true
            $out=Join-Path $stage $leaf
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$out,$false)
        }
    }finally{$archive.Dispose()}
    $hashes=@{}
    foreach($line in [IO.File]::ReadAllLines((Join-Path $stage 'SHA256SUMS'))){
        if($line -cnotmatch '^([a-f0-9]{64}) \*([A-Za-z0-9._-]+)$'){throw 'Unexpected inner checksum syntax.'}
        $digest=$Matches[1];$leaf=$Matches[2]
        if($leaf -cnotin $expected -or $leaf -ceq 'SHA256SUMS' -or $hashes.ContainsKey($leaf) -or (Digest (Join-Path $stage $leaf)) -cne $digest){throw 'Approved package member checksum mismatch.'}
        $hashes[$leaf]=$digest
    }
    if($hashes.Count -ne 7 -or $hashes['agent.exe'] -cne $approved.AgentSha -or (Get-Item -LiteralPath (Join-Path $stage 'agent.exe')).Length -ne $approved.AgentLength){throw 'Approved native image pin mismatch.'}
    if(-not $ForegroundOnly -and $hashes['windows-os-user-boot-task.ps1'] -cne $approved.OsUserBootHelperSha){throw 'Approved OS-user boot helper checksum mismatch; nothing installed.'}
    $info=[IO.File]::ReadAllLines((Join-Path $stage 'BUILD-INFO.txt'))
    if(('source_commit='+$approved.Source) -cnotin $info -or 'windows_unattended_reboot_verified=false' -cnotin $info){throw 'Unexpected approved build information.'}
    $null=FixedPath $prefix
    if(Test-Path -LiteralPath $prefix){throw 'Installation appeared during download; no overwrite.'}
    $artifact=Join-Path $stage 'agent.exe'
    & $artifact install --prefix $prefix --sha256 $approved.AgentSha --relay $approved.Relay --root $cwd --name $name --access-mode os-user --confirm-os-user-access --allow-remote-https
    if($LASTEXITCODE -ne 0){throw 'Native dormant installation refused.'}
    $installed=Join-Path $prefix 'agent.exe';$launch=Join-Path $prefix 'launch.json'
    if((Digest $installed) -cne $approved.AgentSha){throw 'Installed native image differs; no pairing attempted.'}
    $config=AssertLocalV3 $launch $name
    $receiptHash=Digest $launch
    if(Test-Path -LiteralPath (Join-Path $prefix 'state')){throw 'Unexpected active credential/state after dormant installation; no pairing attempted.'}
}finally{
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
}
# Real owner browser pairing is a distinct trusted-relay action, not shell
# authorization. The native one-shot verifier establishes a dormant grant
# only, not a live WSS session, online device or boot eligibility.
& $installed remote --pair-os-user --prefix $prefix
if($LASTEXITCODE -ne 0){throw 'Dormant pairing not completed. Verified installation retained; no startup.'}
PrivateFile (Join-Path $prefix 'os-user-pair.json') 2MB
if((Digest $launch) -cne $receiptHash -or (Digest $installed) -cne $approved.AgentSha){throw 'Dormant receipt changed after pairing; verification stopped.'}
$verified=@(& $installed remote --verify-os-user --prefix $prefix)
$exitCode=$LASTEXITCODE
$verified|Write-Output
if($exitCode -ne 0 -or $verified -cnotcontains 'Dormant grant verified. Device remains inactive; no tool access was enabled.'){throw 'Dormant verification did not establish the exact inactive state. No boot task attempted.'}
if((Digest $launch) -cne $receiptHash -or (Digest $installed) -cne $approved.AgentSha -or (Test-Path -LiteralPath (Join-Path $prefix 'state'))){throw 'Unexpected post-verification state; no startup attempted.'}
if($ForegroundOnly){
    Write-Host 'Dormant grant verified. Starting only this explicitly selected ordinary-account foreground session; no task registration or elevation.'
    $readyMarker='Verified native OS-user runtime ready (foreground session).'
    $ready=$false
    & $installed remote --run-os-user --prefix $prefix | ForEach-Object {
        if($_ -ceq $readyMarker){$ready=$true}
        Write-Output $_
    }
    $runExit=$LASTEXITCODE
    if($runExit -ne 0 -or -not $ready){throw 'Actual foreground readiness was not established or the session failed. The verified installation and pairing are retained; no boot task was registered.'}
    Write-Host 'The actual verified foreground session ended. No background task has been registered.'
    return
}
# The native probe must authenticate an actual runtime, exchange ready
# control frames, gracefully stop its own session and clean up before any
# task setup. A dormant grant or mere foreground marker is insufficient.
$pairPath=Join-Path $prefix 'os-user-pair.json'
PrivateFile $pairPath 2MB
$pairHash=Digest $pairPath
$probe=@(& $installed remote --probe-os-user-ready --prefix $prefix)
$probeExit=$LASTEXITCODE
$probe|Write-Output
$probeMarker='Verified native OS-user readiness probe completed and stopped.'
if($probeExit -ne 0 -or @($probe|Where-Object {$_ -ceq $probeMarker}).Count -ne 1){throw 'Actual native readiness-and-owned-stop was not verified. Installation and pairing retained; no UAC or boot task attempted.'}
$null=FixedPath $prefix
$null=AssertLocalV3 $launch $name
PrivateFile $pairPath 2MB
if((Digest $launch) -cne $receiptHash -or (Digest $pairPath) -cne $pairHash -or (Digest $installed) -cne $approved.AgentSha){throw 'Verified installation/receipt changed during readiness probe. No task attempted.'}
$canonicalPrefix='\\?\'+$prefix
$canonicalImage=$canonicalPrefix+'\agent.exe'
$expectedArgs='remote --resume-os-user --prefix "'+$canonicalPrefix+'"'
# Fixed XML is only bounded local task data. The elevated helper never
# registers supplied XML: it validates expected fields and builds COM
# task settings itself, tied to the exact verified ordinary account.
$xml=[xml]'<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="ordinary"><UserId/><LogonType>Password</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers><Actions Context="ordinary"><Exec><Command/><Arguments/><WorkingDirectory/></Exec></Actions></Task>'
$ns=[Xml.XmlNamespaceManager]::new($xml.NameTable)
$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
$xml.SelectSingleNode('/t:Task/t:Principals/t:Principal/t:UserId',$ns).InnerText=$id.User.Value
$xml.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:Command',$ns).InnerText=$canonicalImage
$xml.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:Arguments',$ns).InnerText=$expectedArgs
$xml.SelectSingleNode('/t:Task/t:Actions/t:Exec/t:WorkingDirectory',$ns).InnerText=$canonicalPrefix
$definition=$xml.OuterXml
if($definition.Length -gt 65536){throw 'Exact task definition exceeds bound.'}
function TextDigest([string]$text){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash([Text.UTF8Encoding]::new($false,$true).GetBytes($text))).Replace('-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
}
$plan=@{
    OwnerSid=$id.User.Value;Prefix=$canonicalPrefix;DefinitionXml=$definition;DefinitionHash=(TextDigest $definition)
    Url=$approved.PackageUrl;ArchiveHash=$approved.ArchiveSha;ArchiveLength=$approved.ArchiveLength;AgentHash=$approved.AgentSha;HelperHash=$approved.OsUserBootHelperSha;LaunchHash=$receiptHash;PairHash=$pairHash
}
Write-Host 'Actual native readiness and stopped state verified. Windows will request necessary administrator authorization and this same ordinary account password for its startup task. No separate local YES or account-rights grant.'
$encodedData=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($plan|ConvertTo-Json -Compress)))
# Comments omitted from the encoded fixed bootstrap to retain Windows command-line headroom.
$fixedBootstrap=@'
$ErrorActionPreference='Stop'
$adminIdentity=[Security.Principal.WindowsIdentity]::GetCurrent()
$adminPrincipal=[Security.Principal.WindowsPrincipal]::new($adminIdentity)
if(-not $adminPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $adminIdentity.User.Value -in @('S-1-5-18','S-1-5-19','S-1-5-20') -or $adminIdentity.User.Value -eq $plan.OwnerSid){
    throw 'Separate interactive local administrator authorization required.'
}
if($plan.OwnerSid -cnotmatch '^S-1-5-21-[0-9-]+$' -or $plan.DefinitionHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.LaunchHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.PairHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.ArchiveHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.AgentHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.HelperHash -cnotmatch '^[0-9a-f]{64}$' -or $plan.Url -cnotmatch '^https://github\.com/hctty27/ai-commander/releases/download/v[0-9A-Za-z.+-]+/ai-commander-v[0-9A-Za-z.+-]+-windows-x64-agent\.zip$'){
    throw 'Invalid approved release pins.'
}
function VerifiedHash([string]$file){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{
        $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}
        finally{$stream.Dispose()}
    }finally{$sha.Dispose()}
}
$programFiles=[Environment]::GetFolderPath('ProgramFiles')
if([string]::IsNullOrWhiteSpace($programFiles) -or $programFiles -notmatch '^[A-Za-z]:\\[^\\]'){throw 'No trusted fixed Program Files directory.'}
$drive=[IO.DriveInfo]::new($programFiles.Substring(0,3))
if($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS'){throw 'Admin staging requires fixed local NTFS.'}
$trusted=@('S-1-5-18','S-1-5-32-544',$adminIdentity.User.Value)
try{$trusted+=([Security.Principal.NTAccount]::new('NT SERVICE','TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value}catch{}
$cursor=$programFiles
while($cursor){
    $attr=[IO.File]::GetAttributes($cursor)
    if(($attr -band [IO.FileAttributes]::ReparsePoint) -or -not($attr -band [IO.FileAttributes]::Directory)){throw 'Unsafe admin staging ancestor.'}
    $acl=[IO.Directory]::GetAccessControl($cursor)
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -notin $trusted){throw 'Untrusted administrative staging ancestor owner.'}
    $danger=0x000D0040
    if($cursor -ieq $programFiles){$danger=$danger -bor 0x6}
    foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($ace.AccessControlType -eq 'Allow' -and -not($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and $ace.IdentityReference.Value -notin $trusted -and (([int]$ace.FileSystemRights -band $danger) -ne 0)){
            throw 'Untrusted write/delete authority on administrative staging ancestor.'
        }
    }
    $cursor=[IO.Path]::GetDirectoryName($cursor)
}
$stage=Join-Path $programFiles ('AI-Commander-Setup-'+[Guid]::NewGuid().ToString('N'))
$security=[Security.AccessControl.DirectorySecurity]::new()
$security.SetOwner($adminIdentity.User)
$security.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach($sid in @($adminIdentity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,[Security.AccessControl.PropagationFlags]::None,'Allow'))
}
if(Test-Path -LiteralPath $stage){throw 'Admin staging collision.'}
[IO.Directory]::CreateDirectory($stage,$security)|Out-Null
try{
    $actualAcl=[IO.Directory]::GetAccessControl($stage)
    $rules=@($actualAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if($actualAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $adminIdentity.User.Value -or -not $actualAcl.AreAccessRulesProtected -or $rules.Count -ne 2 -or ([IO.File]::GetAttributes($stage) -band [IO.FileAttributes]::ReparsePoint)){throw 'Admin staging ACL not exact.'}
    foreach($rule in $rules){
        if($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -notin @($adminIdentity.User.Value,'S-1-5-18') -or $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl){throw 'Unexpected admin staging access rule.'}
    }
    $env:TEMP=$stage;$env:TMP=$stage
    $env:USERPROFILE=[Environment]::GetFolderPath('UserProfile')
    $env:HOME=$env:USERPROFILE
    $env:APPDATA=[Environment]::GetFolderPath('ApplicationData')
    $env:LOCALAPPDATA=[Environment]::GetFolderPath('LocalApplicationData')
    $zip=Join-Path $stage 'package.zip'
    Invoke-WebRequest -Uri $plan.Url -UseBasicParsing -OutFile $zip -TimeoutSec 120 -MaximumRedirection 5
    if((Get-Item -LiteralPath $zip).Length -ne $plan.ArchiveLength -or (VerifiedHash $zip) -cne $plan.ArchiveHash){throw 'Approved archive failed independent elevated verification.'}
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::OpenRead($zip)
    $helper=Join-Path $stage 'windows-os-user-boot-task.ps1'
    try{
        $members=@($archive.Entries|Where-Object {$_.FullName -ceq 'windows-os-user-boot-task.ps1'})
        if($members.Count -ne 1 -or $members[0].Length -gt 1MB){throw 'Invalid verified helper archive member.'}
        $src=$members[0].Open()
        try{
            $dst=[IO.File]::Open($helper,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$src.CopyTo($dst)}finally{$dst.Dispose()}
        }finally{$src.Dispose()}
    }finally{$archive.Dispose()}
    if((VerifiedHash $helper) -cne $plan.HelperHash){throw 'Approved helper failed independent elevated verification.'}
    $raw=[string]$plan.DefinitionXml
    if($raw.Length -gt 65536 -or $raw -match '<!DOCTYPE|<!ENTITY'){throw 'Unsafe bounded task definition.'}
    $definition=Join-Path $stage 'boot.xml'
    [IO.File]::WriteAllText($definition,$raw,[Text.UTF8Encoding]::new($false,$true))
    if((VerifiedHash $definition) -cne $plan.DefinitionHash){throw 'Exact task definition digest differs from local consent.'}
    $xml=[xml]$raw
    $ns=[Xml.XmlNamespaceManager]::new($xml.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $owners=$xml.SelectNodes('/t:Task/t:Principals/t:Principal/t:UserId',$ns)
    $prefixes=$xml.SelectNodes('/t:Task/t:Actions/t:Exec/t:WorkingDirectory',$ns)
    if($owners.Count -ne 1 -or $owners[0].InnerText -cne $plan.OwnerSid -or $prefixes.Count -ne 1 -or $prefixes[0].InnerText -cne $plan.Prefix){throw 'Task SID or canonical prefix changed since local approval.'}
    & $helper -Definition $definition -Sha256 $plan.AgentHash -ApprovedOwnerSid $plan.OwnerSid -ApprovedDefinitionHash $plan.DefinitionHash -ApprovedLaunchHash $plan.LaunchHash -ApprovedPairHash $plan.PairHash
}finally{
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
}
'@
$prefixCode='$ErrorActionPreference=''Stop''; $env:PSModulePath=[IO.Path]::Combine($PSHOME,''Modules''); $env:Path=[Environment]::GetFolderPath(''System''); [IO.Directory]::SetCurrentDirectory([Environment]::GetFolderPath(''System'')); $plan=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('''+$encodedData+'''))|ConvertFrom-Json)'
$encodedCommand=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($prefixCode+[Environment]::NewLine+$fixedBootstrap))
$powershell=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\powershell.exe')
if($encodedCommand.Length -gt 28000){throw 'Admin invocation exceeds safe Windows command-line bound; installation and pairing retained.'}
try{
    $elevated=Start-Process -FilePath $powershell -Verb RunAs -ArgumentList @('-NoProfile','-EncodedCommand',$encodedCommand) -WorkingDirectory ([Environment]::GetFolderPath('System')) -PassThru
    $null=$elevated.Handle
    $elevated.WaitForExit()
    if($null -eq $elevated.ExitCode -or $elevated.ExitCode -ne 0){throw 'Trusted ordinary-account startup registration did not report success.'}
}catch{throw ('Windows startup not confirmed. Exact installation and pairing are retained; no force-stop or account-rights grant was attempted. Inspect the exact task if registration was reached. '+$_.Exception.Message)}
Write-Host 'The trusted helper reported the exact ordinary-account startup task running. Confirm the device online in the authenticated dashboard. Actual unattended reboot remains unverified.'
