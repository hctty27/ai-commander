param([Parameter(Mandatory=$true)][string]$Candidate)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'disposable CI runner required'}
$candidatePath=(Resolve-Path -LiteralPath $Candidate).Path
$node=(Get-Command node.exe).Source
$upstream=(Resolve-Path -LiteralPath 'frozen-upstream').Path
$oracle=(Resolve-Path -LiteralPath 'tests/windows_case_rename_reference.mjs').Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ('aic-case-rename-'+$nonce)
$user='aic'+$nonce.Substring(0,12)
$sid=$null;$proc=$null;$failure=$null;$local=$null
try{
    New-Item -ItemType Directory -Path $base | Out-Null
    $random=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($random)}finally{$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $local=New-LocalUser -Name $user -Password $secure -Description 'Disposable Windows case rename differential' -AccountNeverExpires
    $sid=$local.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $local}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid}){throw 'unexpected administrator account'}
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$secure);$secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture-only ACL grant failed'}
    $exe=Join-Path $base 'native.exe'
    Copy-Item -LiteralPath $candidatePath -Destination $exe
    if((Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash){throw 'candidate copy checksum mismatch'}
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$expectedSid='__SID__'
$node='__NODE__'
$upstream='__UPSTREAM__'
$oracle='__ORACLE__'
$exe=Join-Path $base 'native.exe'
$report=Join-Path $base 'report.txt'
$utf8=[Text.UTF8Encoding]::new($false)
$sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access
function Say([string]$msg){Add-Content -LiteralPath $report -Value $msg -Encoding UTF8}
function Check([bool]$ok,[string]$label){if(-not $ok){throw $label};Say ('PASS '+$label)}
function Json($obj){return ConvertTo-Json -InputObject $obj -Depth 12 -Compress}
function Parse-Wires([string]$raw,[int]$expected,[string]$label){
    # Windows PowerShell 5 can emit a top-level JSON array as one pipeline
    # object; @($raw | ConvertFrom-Json) measured 1 although actual wire has 6.
    # Wrap only for parsing, preserving exact original/native JSON already logged.
    $trim=$raw.Trim()
    if(-not $trim.StartsWith('[') -or -not $trim.EndsWith(']')){throw ($label+' wire is not a JSON array')}
    $envelope=ConvertFrom-Json -InputObject ('{"results":'+$trim+'}') -ErrorAction Stop
    $rows=$envelope.results
    if($rows -isnot [Array]){throw ($label+' decoded wire is not an array')}
    Say ($label+' decoded exact wire count='+$rows.Count+' expected='+$expected)
    Check ($rows.Count -eq $expected) ($label+' returned exactly all tool result wires')
    foreach($row in $rows){
        if($null -eq $row -or $row.content -isnot [Array] -or $row.content.Count -lt 1 -or $row.content[0].type -cne 'text' -or $row.content[0].text -isnot [string]){
            throw ($label+' unexpected tool result shape')
        }
        if($row.PSObject.Properties['isError'] -and $row.isError -isnot [bool]){throw ($label+' invalid isError type')}
    }
    return ,$rows
}
# Identity probe is the proven read-only Win32 handle method from
# windows_structured_acl_candidate.ps1, including volume and link count.
$identitySource=@"
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class CaseRenameIdentity {
 [StructLayout(LayoutKind.Sequential)] struct Info {
   public uint Attr; public System.Runtime.InteropServices.ComTypes.FILETIME Created, Access, Write;
   public uint Volume, SizeHi, SizeLo, Links, IndexHi, IndexLo;
 }
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info data);
 public static string Id(string path) {
   using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
     Info data; if(!GetFileInformationByHandle(f.SafeFileHandle,out data)) throw new Win32Exception(Marshal.GetLastWin32Error());
     return data.Volume.ToString("X8")+":"+data.IndexHi.ToString("X8")+data.IndexLo.ToString("X8");
   }
 }
 public static uint Links(string path) {
   using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
     Info data; if(!GetFileInformationByHandle(f.SafeFileHandle,out data)) throw new Win32Exception(Marshal.GetLastWin32Error());
     return data.Links;
   }
 }
}
"@
function New-SyntheticFile([string]$p,[string]$text,[switch]$Protected) {
    [IO.File]::WriteAllBytes($p,$utf8.GetBytes($text))
    [IO.File]::SetLastWriteTimeUtc($p,[DateTime]::new(2025,2,3,4,5,6,[DateTimeKind]::Utc))
    $current=[IO.File]::GetAccessControl($p,$sections)
    Check ($current.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $expectedSid) ('native standardized fixture owner '+[IO.Path]::GetFileName($p))
    if($Protected){
        $acl=[IO.File]::GetAccessControl($p,[Security.AccessControl.AccessControlSections]::Access)
        $acl.SetAccessRuleProtection($true,$false)
        foreach($rule in @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))){$acl.RemoveAccessRuleAll($rule)}
        $owner=[Security.Principal.SecurityIdentifier]::new($expectedSid)
        $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner,'FullControl','Allow'))
        $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'),'FullControl','Allow'))
        [IO.File]::SetAccessControl($p,$acl)
        Check (([IO.File]::GetAccessControl($p,$sections)).AreAccessRulesProtected) 'case-only source has actual protected owner ACL'
    }
}
function FileMeta([string]$p) {
    return [ordered]@{
        name=[IO.Path]::GetFileName($p)
        id=[CaseRenameIdentity]::Id($p)
        links=[CaseRenameIdentity]::Links($p)
        acl=([IO.File]::GetAccessControl($p,$sections)).GetSecurityDescriptorSddlForm($sections)
        bytes=[Convert]::ToBase64String([IO.File]::ReadAllBytes($p))
        mtime=[IO.File]::GetLastWriteTimeUtc($p).Ticks
        attrs=[int][IO.File]::GetAttributes($p)
    }
}
function Snapshot([string]$dir){
    $out=@()
    foreach($entry in @([IO.Directory]::EnumerateFileSystemEntries($dir)|Sort-Object -CaseSensitive)){
        if([IO.Directory]::Exists($entry)){throw ('unexpected directory in leaf fixture '+$entry)}
        $out+=,(FileMeta $entry)
    }
    return ,$out
}
function Exact([object]$a,[object]$b){return (Json $a) -ceq (Json $b)}
function PayloadSame($a,$b,[bool]$sameLinks=$true){
    return $a.id -ceq $b.id -and $a.acl -ceq $b.acl -and $a.bytes -ceq $b.bytes -and $a.mtime -eq $b.mtime -and $a.attrs -eq $b.attrs -and (-not $sameLinks -or $a.links -eq $b.links)
}
function ByName($rows,[string]$name){
    $matches=@($rows|Where-Object {$_.name -ceq $name})
    if($matches.Count -ne 1){throw ('expected exactly one leaf '+$name)}
    return $matches[0]
}
function Seed([string]$variant){
    $parent=Join-Path $base $variant
    $root=Join-Path $parent 'Allowed'
    New-Item -ItemType Directory -Path $parent,$root | Out-Null
    foreach($dir in @('case','occupied','hard','readonly','out','no-write')){
        New-Item -ItemType Directory -Path (Join-Path $root $dir) | Out-Null
    }
    New-SyntheticFile (Join-Path $root 'case\Readme.txt') 'CASE SENTINEL' -Protected
    New-SyntheticFile (Join-Path $root 'occupied\source.txt') 'OCCUPIED SOURCE'
    New-SyntheticFile (Join-Path $root 'occupied\target.txt') 'OCCUPIED TARGET'
    New-SyntheticFile (Join-Path $root 'hard\source.txt') 'HARD LINK SENTINEL'
    $hardSource=Join-Path $root 'hard\source.txt'
    $hardAlias=Join-Path $root 'hard\alias.txt'
    & fsutil.exe hardlink create $hardAlias $hardSource | Out-Null
    Check ($LASTEXITCODE -eq 0 -and [CaseRenameIdentity]::Id($hardSource) -ceq [CaseRenameIdentity]::Id($hardAlias) -and [CaseRenameIdentity]::Links($hardSource) -eq 2) ('distinct hard-link leaves same native identity '+$variant)
    New-SyntheticFile (Join-Path $root 'readonly\source.txt') 'READ ONLY SOURCE'
    $readOnly=Join-Path $root 'readonly\target.txt'
    New-SyntheticFile $readOnly 'READ ONLY TARGET'
    [IO.File]::SetAttributes($readOnly,([IO.File]::GetAttributes($readOnly) -bor [IO.FileAttributes]::ReadOnly))
    New-SyntheticFile (Join-Path $root 'out\in.txt') 'INSIDE SENTINEL'
    New-SyntheticFile (Join-Path $parent 'outside.txt') 'OUTSIDE SENTINEL'
    New-SyntheticFile (Join-Path $root 'no-write\Readme.txt') 'NO WRITE SENTINEL'
    $drive=[IO.DriveInfo]::new($root.Substring(0,3))
    Check ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS') ('actual fixed NTFS fixture '+$variant)
    $case=Join-Path $root 'case'
    $names=@([IO.Directory]::EnumerateFileSystemEntries($case)|ForEach-Object {[IO.Path]::GetFileName($_)})
    Check ($names.Count -eq 1 -and $names[0] -ceq 'Readme.txt' -and [CaseRenameIdentity]::Id((Join-Path $case 'Readme.txt')) -ceq [CaseRenameIdentity]::Id((Join-Path $case 'README.txt'))) ('ordinary case-insensitive directory confirmed by actual identity '+$variant)
    return $root
}
function FullSnapshot([string]$root){
    $snap=[ordered]@{}
    foreach($dir in @('case','occupied','hard','readonly','out','no-write')){$snap[$dir]=Snapshot (Join-Path $root $dir)}
    $snap['outside']=FileMeta (Join-Path (Split-Path $root -Parent) 'outside.txt')
    return $snap
}
function Run-Bounded([string]$Program,[string[]]$Arguments,[string]$Output,[string]$InputPath=''){
    $quoted=@($Arguments|ForEach-Object {
        if($_.Contains('"')){throw 'unexpected quote in fixture argument'}
        '"'+$_+'"'
    })
    $err=$Output+'.stderr'
    $params=@{FilePath=$Program;ArgumentList=$quoted;WorkingDirectory=$base;PassThru=$true;RedirectStandardOutput=$Output;RedirectStandardError=$err}
    if($InputPath){$params['RedirectStandardInput']=$InputPath}
    $child=Start-Process @params
    $null=$child.Handle
    if(-not $child.WaitForExit(60000)){ $child.Kill();[void]$child.WaitForExit(10000);throw 'bounded owned child timeout' }
    if($child.ExitCode -ne 0){Say ('CHILD STDERR '+[IO.File]::ReadAllText($err));throw ('actual tool process exit '+$child.ExitCode)}
}
$exit=0
try{
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($id)
    Check ($id.User.Value -eq $expectedSid -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and @($id.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -eq 0) 'actual ordinary standard account token'
    # Alternate credential Start-Process can inherit runneradmin profile vars.
    # Give each spawned process a private synthetic environment, not parent data.
    $localHome=Join-Path $base 'ProcessHome'
    New-Item -ItemType Directory -Path $localHome | Out-Null
    $env:USERPROFILE=$localHome;$env:HOME=$localHome;$env:APPDATA=$localHome;$env:LOCALAPPDATA=$localHome;$env:TEMP=$localHome;$env:TMP=$localHome
    Say 'STAGE compiling read-only native identity probe under actual standard token and fixture temp'
    Add-Type -TypeDefinition $identitySource -ErrorAction Stop
    Say 'STAGE native identity probe compiled'
    $originalRoot=Seed 'Original'
    $nativeRoot=Seed 'Native'
    $beforeOriginal=FullSnapshot $originalRoot
    $beforeNative=FullSnapshot $nativeRoot
    Say ('ORIGINAL BEFORE '+(Json $beforeOriginal))
    Say ('NATIVE BEFORE '+(Json $beforeNative))
    $plan=@(
        @{name='move_file';args=@{source='case/Readme.txt';destination='case/README.txt'}}
        @{name='move_file';args=@{source='occupied/source.txt';destination='occupied/target.txt'}}
        @{name='move_file';args=@{source='hard/source.txt';destination='hard/alias.txt'}}
        @{name='move_file';args=@{source='readonly/source.txt';destination='readonly/target.txt'}}
        @{name='move_file';args=@{source='out/in.txt';destination='../outside.txt'}}
        @{name='move_file';args=@{source='../outside.txt';destination='out/inbound.txt'}}
    )
    $input=Join-Path $base 'plan.json'
    [IO.File]::WriteAllText($input,(Json $plan),$utf8)
    $originalWire=Join-Path $base 'original-wire.json'
    Run-Bounded $node @($oracle,$upstream,$originalRoot,$input,$originalWire) (Join-Path $base 'original-stdout.txt')
    $originalRaw=[IO.File]::ReadAllText($originalWire)
    Say ('ORIGINAL WIRE EXACT '+$originalRaw)
    $o=Parse-Wires $originalRaw $plan.Count 'actual original public handler first'
    $afterOriginal=FullSnapshot $originalRoot
    Say ('ORIGINAL AFTER '+(Json $afterOriginal))
    # Original expected primary case must be evidenced before candidate.
    Check (-not $o[0].isError -and $o[0].content[0].text -ceq 'Successfully moved case/Readme.txt to case/README.txt') 'frozen original case-only move succeeds exact response'
    Check ($afterOriginal.case.Count -eq 1 -and $afterOriginal.case[0].name -ceq 'README.txt' -and (PayloadSame $beforeOriginal.case[0] $afterOriginal.case[0])) 'original leaf case changed; exact file identity ACL bytes mtime attributes and link count retained'
    # Occupied distinct target is observed, never assumed to match preview policy.
    if($o[1].isError){
        Check (Exact $beforeOriginal.occupied $afterOriginal.occupied) 'original occupied refusal unchanged'
    }else{
        Check ($afterOriginal.occupied.Count -eq 1 -and $afterOriginal.occupied[0].name -ceq 'target.txt' -and (PayloadSame (ByName $beforeOriginal.occupied 'source.txt') $afterOriginal.occupied[0])) 'original occupied target replacement measured on synthetic files'
    }
    # Hard-link aliases are different directory entries, despite same identity.
    if($o[2].isError){
        Check (Exact $beforeOriginal.hard $afterOriginal.hard) 'original hard-link refusal unchanged'
    }else{
        Check ($afterOriginal.hard.Count -in @(1,2)) 'original hard-link resulting entry count'
        foreach($entry in $afterOriginal.hard){
            Check ($entry.name -cin @('source.txt','alias.txt') -and (PayloadSame $beforeOriginal.hard[0] $entry $false) -and $entry.links -eq $afterOriginal.hard.Count) 'original hard-link retains correct identity ACL bytes mtime'
        }
        Check (@($afterOriginal.hard|Where-Object {$_.name -ceq 'alias.txt'}).Count -eq 1) 'original hard-link destination no alien entry'
    }
    Check ($o[3].isError -and (Exact $beforeOriginal.readonly $afterOriginal.readonly)) 'original read-only target refused; both files unchanged'
    Check ($o[4].isError -and $o[5].isError -and (Exact $beforeOriginal.out $afterOriginal.out) -and (Exact $beforeOriginal.outside $afterOriginal.outside)) 'original both outside-authorization moves refused; all bytes identities ACL unchanged'
    Check (Exact $beforeOriginal.'no-write' $afterOriginal.'no-write') 'original unused no-write control untouched'
    # Exact candidate uses the same public Executor invoke path via existing
    # compiled file_view_reference. No uncertain terminal or WSS operation.
    $nativeWire=Join-Path $base 'native-wire.json'
    Run-Bounded $exe @($nativeRoot,'--allow-write') $nativeWire $input
    $nativeRaw=[IO.File]::ReadAllText($nativeWire)
    Say ('NATIVE WIRE EXACT '+$nativeRaw)
    $n=Parse-Wires $nativeRaw $plan.Count 'actual native Executor'
    $afterNative=FullSnapshot $nativeRoot
    Say ('NATIVE AFTER '+(Json $afterNative))
    Check (-not $n[0].isError -and $n[0].content.Count -eq 1 -and $o[0].content.Count -eq 1 -and $n[0].content[0].type -ceq $o[0].content[0].type -and $n[0].content[0].text -ceq $o[0].content[0].text) 'candidate actual case-only public success wire exactly matches frozen original content and status'
    Check ($afterNative.case.Count -eq 1 -and $afterNative.case[0].name -ceq 'README.txt' -and (PayloadSame $beforeNative.case[0] $afterNative.case[0])) 'candidate actual leaf case changed with exact native file identity ACL bytes mtime attributes and link count retained'
    foreach($index in @(1,2,3)){
        $dir=@('case','occupied','hard','readonly')[$index]
        Check ($n[$index].isError -eq $true -and $n[$index].content[0].text -ceq 'destination exists; preview does not overwrite' -and (Exact $beforeNative[$dir] $afterNative[$dir])) ('native no-overwrite control unchanged '+$dir)
    }
    Check ($n[4].isError -eq $true -and $n[5].isError -eq $true -and (Exact $beforeNative.out $afterNative.out) -and (Exact $beforeNative.outside $afterNative.outside)) 'native both outside-root authorization refusals unchanged'
    $noWritePlan=@(@{name='move_file';args=@{source='no-write/Readme.txt';destination='no-write/README.txt'}})
    $noWriteInput=Join-Path $base 'no-write-plan.json'
    [IO.File]::WriteAllText($noWriteInput,(Json $noWritePlan),$utf8)
    $noWriteWire=Join-Path $base 'no-write-wire.json'
    Run-Bounded $exe @($nativeRoot) $noWriteWire $noWriteInput
    $noWriteRaw=[IO.File]::ReadAllText($noWriteWire)
    Say ('NATIVE NO-WRITE WIRE EXACT '+$noWriteRaw)
    $nw=Parse-Wires $noWriteRaw 1 'actual native no-write'
    Check ($nw.Count -eq 1 -and $nw[0].isError -eq $true -and (Exact $beforeNative.'no-write' (Snapshot (Join-Path $nativeRoot 'no-write')))) 'native read-only local policy never permits case-only rename'
    # All directories have exactly the observed validated entry sets, not
    # merely successful response text. Verify no extra staging or output leaf.
    foreach($root in @($originalRoot,$nativeRoot)){
        $dirs=@([IO.Directory]::EnumerateFileSystemEntries($root)|ForEach-Object {[IO.Path]::GetFileName($_)}|Sort-Object -CaseSensitive)
        Check ((Json $dirs) -ceq (Json @('case','hard','no-write','occupied','out','readonly'))) 'no unexpected root staging entries'
        $parent=Split-Path $root -Parent
        $leaves=@([IO.Directory]::EnumerateFileSystemEntries($parent)|ForEach-Object {[IO.Path]::GetFileName($_)}|Sort-Object -CaseSensitive)
        Check ((Json $leaves) -ceq (Json @('Allowed','outside.txt'))) 'no unauthorized parent staging entries'
    }
    # Extra native-only guards. These intentionally preserve the preview
    # no-overwrite/ordinary-path authorization behavior, even if the old
    # implementation would overwrite or accept some ambiguous requests.
    $guard=Join-Path $nativeRoot 'guards'
    New-Item -ItemType Directory -Path $guard | Out-Null
    foreach($leaf in @('ReadOnly.txt','Linked.txt','Mixed.txt','Same.txt','Locked.txt','Absolute.txt')){
        New-SyntheticFile (Join-Path $guard $leaf) ('GUARD '+$leaf) -Protected
    }
    $readOnly=Join-Path $guard 'ReadOnly.txt'
    [IO.File]::SetAttributes($readOnly,([IO.File]::GetAttributes($readOnly) -bor [IO.FileAttributes]::ReadOnly))
    & fsutil.exe hardlink create (Join-Path $guard 'sibling.txt') (Join-Path $guard 'Linked.txt') | Out-Null
    Check ($LASTEXITCODE -eq 0 -and [CaseRenameIdentity]::Links((Join-Path $guard 'Linked.txt')) -eq 2) 'actual source case alias also has separately named hardlink'
    $beforeGuard=Snapshot $guard
    $absSource=Join-Path $guard 'Absolute.txt'
    $absTarget=Join-Path $guard 'ABSOLUTE.txt'
    $guardPlan=@(
        @{name='move_file';args=@{source='guards/ReadOnly.txt';destination='guards/READONLY.txt'}}
        @{name='move_file';args=@{source='guards/Linked.txt';destination='guards/LINKED.txt'}}
        @{name='move_file';args=@{source='guards/Mixed.TXT';destination='guards/MIXED.TXT'}}
        @{name='move_file';args=@{source='guards/Same.txt';destination='guards/Same.txt'}}
        @{name='move_file';args=@{source='guards/./Mixed.txt';destination='guards/MIXED.txt'}}
        @{name='move_file';args=@{source='guards//Mixed.txt';destination='guards/MIXED.txt'}}
        @{name='move_file';args=@{source='guards/Locked.txt';destination='guards/LOCKED.txt'}}
        @{name='move_file';args=@{source=$absSource;destination=$absTarget}}
    )
    $guardInput=Join-Path $base 'guard-plan.json'
    [IO.File]::WriteAllText($guardInput,(Json $guardPlan),$utf8)
    $guardWire=Join-Path $base 'guard-wire.json'
    $held=[IO.File]::Open((Join-Path $guard 'Locked.txt'),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{Run-Bounded $exe @($nativeRoot,'--allow-write') $guardWire $guardInput}finally{$held.Dispose()}
    $guardRaw=[IO.File]::ReadAllText($guardWire)
    Say ('NATIVE EXTRA GUARD WIRE EXACT '+$guardRaw)
    $g=Parse-Wires $guardRaw $guardPlan.Count 'actual native guard'
    foreach($i in 0..6){
        Check ($g[$i].isError -eq $true -and $g[$i].content[0].text -ceq 'destination exists; preview does not overwrite') ('native ambiguous/readonly/hardlink/locked/same-spelling refusal exact '+$i)
    }
    Check (-not $g[7].isError -and $g[7].content[0].text -ceq "Successfully moved $absSource to $absTarget") 'exact native ordinary DOS absolute case rename success'
    $afterGuard=Snapshot $guard
    Check ($beforeGuard.Count -eq $afterGuard.Count -and (PayloadSame (ByName $beforeGuard 'Absolute.txt') (ByName $afterGuard 'ABSOLUTE.txt'))) 'absolute case-only spelling identity ACL bytes mtime unchanged'
    foreach($name in @('ReadOnly.txt','Linked.txt','sibling.txt','Mixed.txt','Same.txt','Locked.txt')){
        Check (Exact (ByName $beforeGuard $name) (ByName $afterGuard $name)) ('actual refused guard leaf unchanged '+$name)
    }

    # A nonempty, explicitly case-sensitive directory with distinct entries
    # is only tested if this real runner permits its synthetic standard user
    # to mark an empty fixture directory. No rights/system settings changed.
    $cs=Join-Path $nativeRoot 'CaseSensitiveFixture'
    New-Item -ItemType Directory -Path $cs | Out-Null
    $oldError=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try{$csResult=& fsutil.exe file setCaseSensitiveInfo $cs enable 2>&1;$csExit=$LASTEXITCODE}
    finally{$ErrorActionPreference=$oldError}
    if($csExit -eq 0){
        New-SyntheticFile (Join-Path $cs 'Distinct.txt') 'CASE SENSITIVE SOURCE'
        New-SyntheticFile (Join-Path $cs 'DISTINCT.txt') 'CASE SENSITIVE TARGET'
        $csBefore=Snapshot $cs
        Check ($csBefore.Count -eq 2 -and (ByName $csBefore 'Distinct.txt').id -cne (ByName $csBefore 'DISTINCT.txt').id) 'actual distinct case-sensitive leaf identities'
        $csPlan=@(@{name='move_file';args=@{source='CaseSensitiveFixture/Distinct.txt';destination='CaseSensitiveFixture/DISTINCT.txt'}})
        $csInput=Join-Path $base 'case-sensitive-plan.json'
        [IO.File]::WriteAllText($csInput,(Json $csPlan),$utf8)
        $csWire=Join-Path $base 'case-sensitive-wire.json'
        Run-Bounded $exe @($nativeRoot,'--allow-write') $csWire $csInput
        $csRaw=[IO.File]::ReadAllText($csWire)
        Say ('NATIVE CASE SENSITIVE WIRE EXACT '+$csRaw)
        $cw=Parse-Wires $csRaw 1 'actual native case-sensitive distinct'
        Check ($cw[0].isError -eq $true -and $cw[0].content[0].text -ceq 'destination exists; preview does not overwrite' -and (Exact $csBefore (Snapshot $cs))) 'native distinct case-sensitive names refused unchanged'
        [IO.File]::Delete((Join-Path $cs 'Distinct.txt'))
        [IO.File]::Delete((Join-Path $cs 'DISTINCT.txt'))
    }else{
        Say ('NOT VERIFIED case-sensitive distinct leaf fixture: ordinary account fsutil exit='+$csExit+'; no elevation or system setting changes')
    }
    Remove-Item -LiteralPath $cs -Force -ErrorAction Stop
    Say 'PASS measured exact original/candidate case-only success; no product permission expansion'
}catch{
    Say ('FAIL '+$_.Exception.Message)
    Say ('POSITION '+$_.InvocationInfo.PositionMessage)
    Say ('STACK '+$_.ScriptStackTrace)
    $exit=1
}finally{
    foreach($variant in @('Original','Native')){
        $parent=Join-Path $base $variant
        if(Test-Path -LiteralPath $parent){
            foreach($file in Get-ChildItem -LiteralPath $parent -Recurse -File -Force){
                if($file.Attributes -band [IO.FileAttributes]::ReadOnly){
                    $file.Attributes=$file.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly)
                }
            }
            Remove-Item -LiteralPath $parent -Recurse -Force
        }
    }
}
if($exit -eq 0){Say 'COMPLETE differential and actual standard-account cleanup finished'}
Say ('REQUESTED EXIT CODE '+$exit)
exit $exit
'@
    $worker=Join-Path $base 'worker.ps1'
    $body=$body.Replace('__BASE__',$base).Replace('__SID__',$sid).Replace('__NODE__',$node).Replace('__UPSTREAM__',$upstream).Replace('__ORACLE__',$oracle)
    [IO.File]::WriteAllText($worker,$body,[Text.UTF8Encoding]::new($true))
    $ps5="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    # Exact emitted worker source must parse under Windows PowerShell 5 before
    # we attempt the actual standard-account fixture. Do not execute the parser target.
    $parser=Join-Path $base 'parse-worker.ps1'
    $parserCode=@'
param([Parameter(Mandatory=$true)][string]$Target)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
[System.Management.Automation.Language.Parser]::ParseFile($Target,[ref]$tokens,[ref]$errors)|Out-Null
if($errors.Count){
    foreach($error in $errors){Write-Output ("PARSE FAILURE line={0} column={1}: {2}" -f $error.Extent.StartLineNumber,$error.Extent.StartColumnNumber,$error.Message)}
    exit 1
}
Write-Output 'PASS Windows PowerShell parsed actual emitted worker'
exit 0
'@
    [IO.File]::WriteAllText($parser,$parserCode,[Text.UTF8Encoding]::new($true))
    $parseOut=Join-Path $base 'parser-stdout.txt'
    $parseErr=Join-Path $base 'parser-stderr.txt'
    $parse=Start-Process -FilePath $ps5 -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $parser),('"{0}"' -f $worker)) -RedirectStandardOutput $parseOut -RedirectStandardError $parseErr -PassThru
    $null=$parse.Handle
    if(-not $parse.WaitForExit(30000)){$parse.Kill();[void]$parse.WaitForExit(10000);throw 'worker parser timeout'}
    foreach($log in @($parseOut,$parseErr)){if(Test-Path -LiteralPath $log){Get-Content -LiteralPath $log}}
    if($parse.ExitCode -ne 0){throw 'actual emitted worker failed Windows PowerShell parsing'}
    $workerOut=Join-Path $base 'worker-stdout.txt'
    $workerErr=Join-Path $base 'worker-stderr.txt'
    $proc=Start-Process -FilePath $ps5 -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $worker)) -RedirectStandardOutput $workerOut -RedirectStandardError $workerErr -PassThru
    $null=$proc.Handle
    if(-not $proc.WaitForExit(240000)){throw 'disposable standard-account differential timeout'}
    $proc.WaitForExit()
    Write-Output ("WORKER PID {0}; exited={1}; exit code={2}" -f $proc.Id,$proc.HasExited,$proc.ExitCode)
    if($null -eq $proc.ExitCode -or $proc.ExitCode -ne 0){throw 'actual standard-account differential failed'}
    $reportPath=Join-Path $base 'report.txt'
    if(-not(Test-Path -LiteralPath $reportPath)){throw 'actual standard-account report missing'}
    $lines=@(Get-Content -LiteralPath $reportPath -Encoding UTF8)
    if($lines -cnotcontains 'COMPLETE differential and actual standard-account cleanup finished' -or $lines -cnotcontains 'REQUESTED EXIT CODE 0'){throw 'actual worker completion evidence missing'}
}catch{$failure=$_.Exception.Message}
finally{
    if($proc -and -not $proc.HasExited){$proc.Kill();[void]$proc.WaitForExit(10000)}
    $report=Join-Path $base 'report.txt'
    if(Test-Path -LiteralPath $report){Get-Content -LiteralPath $report -Encoding UTF8}
    foreach($stream in @('worker-stdout.txt','worker-stderr.txt')){
        $path=Join-Path $base $stream
        if(Test-Path -LiteralPath $path){
            Write-Output ('WORKER STREAM '+$stream)
            Get-Content -LiteralPath $path -TotalCount 200
        }
    }
    if($sid){
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction Stop
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
        if(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue){throw 'synthetic account retained'}
        if(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"){throw 'synthetic profile retained'}
        Write-Output 'PASS synthetic account/profile removed'
    }
    if(Test-Path -LiteralPath $base){
        try{Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop}
        catch{
            # Only the exact random disposable fixture may need owner cleanup.
            & takeown.exe /F $base /R /D Y | Out-Null
            & icacls.exe $base /grant '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
            Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop
        }
    }
    if(Test-Path -LiteralPath $base){throw 'synthetic fixture retained'}
    Write-Output 'PASS synthetic fixture removed'
}
if($failure){throw $failure}
