# Actual fresh v0.2.1 genuine standard-account one-click boot route.
# Test-only package/elevation brokers; no real UAC dialog or reboot claim.
param([Parameter(Mandatory=$true)][string]$Agent,[Parameter(Mandatory=$true)][string]$Tray)
$ErrorActionPreference='Stop'
if(-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP){throw 'Disposable hosted CI runner required'}
$repoScript=(Resolve-Path 'scripts/install-remote-windows-v0.2.1-candidate.ps1').Path
$repoHelper=(Resolve-Path 'scripts/windows-os-user-boot-task.ps1').Path
$agent=(Resolve-Path -LiteralPath $Agent).Path
$python=(Get-Command python.exe).Source
$mockSource=(Resolve-Path 'tests/windows_os_user_scheduler_mock.py').Path
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path "$env:SystemDrive\" ('aic-win-os-user-boot-'+$nonce)
$user='aic'+$nonce.Substring(0,12)
$sid=$null;$account=$null;$mock=$null;$worker=$null;$stage=$null;$taskName=$null;$taskCreated=$false;$batchGranted=$false;$priorRights=$null;$folder=$null;$failure=$null
$utf8=[Text.UTF8Encoding]::new($false)
function Assert([bool]$ok,[string]$label){if(-not $ok){throw $label};Write-Output ('PASS '+$label)}
function Digest([string]$path){return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Wait-File([string]$path,[int]$seconds,$process){
    $end=[DateTime]::UtcNow.AddSeconds($seconds)
    while(-not(Test-Path -LiteralPath $path)){
        if($process -and $process.HasExited){throw "fixture process exited before $([IO.Path]::GetFileName($path))"}
        if([DateTime]::UtcNow -ge $end){throw "fixture deadline $([IO.Path]::GetFileName($path))"}
        Start-Sleep -Milliseconds 100
    }
}
function Task-Exact($task,[string]$expectedSid,[string]$prefix,[string]$image){
    $d=$task.Definition
    $actual=$d.Principal.UserId
    if($actual.StartsWith('.\')){$actual=$env:COMPUTERNAME+$actual.Substring(1)}
    $resolved=if($actual.StartsWith('S-1-')){$actual}else{([Security.Principal.NTAccount]::new($actual)).Translate([Security.Principal.SecurityIdentifier]).Value}
    $arguments='remote --resume-os-user --prefix "'+$prefix+'"'
    Assert ($resolved -ceq $expectedSid -and $d.Principal.LogonType -eq 1 -and $d.Principal.RunLevel -eq 0 -and $d.Triggers.Count -eq 1 -and $d.Triggers.Item(1).Type -eq 8 -and $d.Triggers.Item(1).Enabled -and $d.Settings.RestartCount -eq 0 -and $d.Settings.MultipleInstances -eq 2 -and $d.Actions.Count -eq 1 -and $d.Actions.Item(1).Path -ceq $image -and $d.Actions.Item(1).Arguments -ceq $arguments -and $d.Actions.Item(1).WorkingDirectory -ceq $prefix) 'exact actual ordinary SID Password LeastPrivilege BootTrigger native resume command, no external restart'
    $acl=[Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(5))
    Assert ($acl.Owner.Value -eq 'S-1-5-32-544' -and $acl.DiscretionaryAcl.Count -eq 3 -and ($acl.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) 'actual task protected ACL shape'
}
try{
    New-Item -ItemType Directory -Path $base|Out-Null
    $random=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($random)}finally{$rng.Dispose()}
    $secure=ConvertTo-SecureString ([Convert]::ToBase64String($random)+'!aA1') -AsPlainText -Force
    $account=New-LocalUser -Name $user -Password $secure -Description 'Disposable actual OS-user scheduler proof' -AccountNeverExpires
    $sid=$account.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if(-not(Get-LocalGroupMember -Group $users.Name|Where-Object {$_.SID.Value -eq $sid})){Add-LocalGroupMember -Group $users.Name -Member $account}
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Assert (-not(Get-LocalGroupMember -Group $admins.Name|Where-Object {$_.SID.Value -eq $sid})) 'exact disposable account is ordinary'
    $cred=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$user",$secure);$secure=$null
    & icacls.exe $base /grant "*$($sid):(OI)(CI)M"|Out-Null
    if($LASTEXITCODE -ne 0){throw 'fixture ACL grant failed'}
    [IO.File]::WriteAllText((Join-Path $base 'standard-sentinel.txt'),'SYNTHETIC BOOT READ',$utf8)
    $mockDir=Join-Path $base 'mock';New-Item -ItemType Directory -Path $mockDir|Out-Null
    # Parent-owned mock evidence is not writable by the ordinary child.
    & icacls.exe $mockDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'|Out-Null
    if($LASTEXITCODE -ne 0){throw 'mock evidence ACL isolation failed'}
    $mock=Start-Process -FilePath $python -ArgumentList @('-u',('"{0}"' -f $mockSource),('"{0}"' -f $mockDir)) -RedirectStandardOutput (Join-Path $mockDir 'stdout.txt') -RedirectStandardError (Join-Path $mockDir 'stderr.txt') -PassThru
    $null=$mock.Handle
    Wait-File (Join-Path $mockDir 'ready.json') 20 $mock
    $ready=Get-Content -LiteralPath (Join-Path $mockDir 'ready.json') -Raw|ConvertFrom-Json
    $origin=([Uri]$ready.origin).GetLeftPart([UriPartial]::Authority)
    Assert ($origin -cmatch '^http://127\.0\.0\.1:[0-9]+$') 'exact test-only loopback relay'
    $pkg=Join-Path $base 'package';New-Item -ItemType Directory -Path $pkg|Out-Null
    Copy-Item -LiteralPath $agent -Destination (Join-Path $pkg 'agent.exe')
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Tray).Path -Destination (Join-Path $pkg 'agent-tray.exe')
    Copy-Item -LiteralPath $repoHelper -Destination (Join-Path $pkg 'windows-os-user-boot-task.ps1')
    Copy-Item -LiteralPath (Resolve-Path 'scripts/windows-boot-task.ps1').Path -Destination (Join-Path $pkg 'windows-boot-task.ps1')
    foreach($leaf in @('windows-device-install.md','LICENSE','PREVIEW-NOTES.md')){[IO.File]::WriteAllText((Join-Path $pkg $leaf),'SYNTHETIC FIXTURE NOT A RELEASE',$utf8)}
    $sourceCommit=(git rev-parse HEAD).Trim()
    [IO.File]::WriteAllLines((Join-Path $pkg 'BUILD-INFO.txt'),@("source_commit=$sourceCommit",'windows_unattended_reboot_verified=false'),$utf8)
    $manifest=@(Get-ChildItem -LiteralPath $pkg -File|Sort-Object Name|ForEach-Object {(Digest $_.FullName)+' *'+$_.Name})
    [IO.File]::WriteAllLines((Join-Path $pkg 'SHA256SUMS'),$manifest,$utf8)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip=Join-Path $base 'synthetic.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$zip)
    $archiveHash=Digest $zip;$agentHash=Digest $agent;$helperHash=Digest $repoHelper;$trayHash=Digest (Join-Path $pkg 'agent-tray.exe');$trayLength=(Get-Item -LiteralPath (Join-Path $pkg 'agent-tray.exe')).Length
    $archiveLength=(Get-Item -LiteralPath $zip).Length;$agentLength=(Get-Item -LiteralPath $agent).Length
    $raw=[IO.File]::ReadAllText($repoScript)
    $row=@'
@{ Version='v0.2.1'; ArchiveSha='__ARCHIVE__'; ArchiveLength=__ALEN__; AgentSha='__AGENT__'; AgentLength=__ELEN__; TraySha='__TRAY__'; TrayLength=__TLEN__; Source='__SOURCE__'; ActiveForeground=$true; TrayLifecycle=$true; BootLifecycle=$true; OsUserUpgrade=$true; OsUserBootHelperSha='__HELPER__'; PackageUrl='https://github.com/hctty27/ai-commander/releases/download/v0.2.1/ai-commander-v0.2.1-windows-x64-agent.zip'; Relay='__RELAY__' }
'@
    $row=$row.Replace('__ARCHIVE__',$archiveHash).Replace('__ALEN__',[string]$archiveLength).Replace('__AGENT__',$agentHash).Replace('__ELEN__',[string]$agentLength).Replace('__TRAY__',$trayHash).Replace('__TLEN__',[string]$trayLength).Replace('__SOURCE__',$sourceCommit).Replace('__HELPER__',$helperHash).Replace('__RELAY__',$origin)
    $https='$relayUri.Scheme -cne ''https'''
    foreach($mark in @('$approved = $null',$https,'$name=[Environment]::MachineName')){Assert (([regex]::Matches($raw,[regex]::Escape($mark))).Count -eq 1) 'exact test-only fixture substitution boundary'}
    $script=$raw.Replace('$approved = $null',('$approved = '+$row)).Replace($https,'$relayUri.Scheme -cne ''http'' -or $relayUri.Host -cne ''127.0.0.1''').Replace('$name=[Environment]::MachineName','$name=''good''')
    $approved=Join-Path $base 'approved.ps1';[IO.File]::WriteAllText($approved,$script,$utf8)
    # Bounded test waiter: runs as ordinary account, never elevates.
    $waitBody=@'
param([string]$Result)
$end=[DateTime]::UtcNow.AddSeconds(100)
while(-not(Test-Path -LiteralPath $Result)){if([DateTime]::UtcNow -ge $end){exit 1};Start-Sleep -Milliseconds 100}
if([IO.File]::ReadAllText($Result) -ceq 'EXACT TASK RUNNING AND AUTHENTICATED'){exit 0};exit 1
'@
    [IO.File]::WriteAllText((Join-Path $base 'wait.ps1'),$waitBody,[Text.UTF8Encoding]::new($true))
    $body=@'
$ErrorActionPreference='Stop'
$base='__BASE__'
$sid='__SID__'
$report=Join-Path $base 'ordinary-report.txt'
$id=[Security.Principal.WindowsIdentity]::GetCurrent();$p=[Security.Principal.WindowsPrincipal]::new($id)
if($id.User.Value -cne $sid -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'wrong standard account'}
$profile=[Environment]::GetFolderPath('UserProfile')
if((Split-Path -Leaf $profile) -ine $id.Name.Split('\')[-1]){throw 'wrong known ordinary profile'}
$local=Join-Path $profile 'AppData\Local'
foreach($dir in @((Join-Path $profile 'AppData'),$local)){if(-not(Test-Path -LiteralPath $dir)){New-Item -ItemType Directory -Path $dir|Out-Null}}
if([Environment]::GetFolderPath('LocalApplicationData') -ine $local){throw 'wrong ordinary LocalAppData'}
$ownTemp=Join-Path $local ('aic-fixture-temp-'+[Guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $ownTemp|Out-Null
if([IO.Directory]::GetAccessControl($ownTemp).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid){throw 'Synthetic ordinary temp owner mismatch'}
$env:TEMP=$ownTemp;$env:TMP=$ownTemp;$env:USERPROFILE=$profile;$env:LOCALAPPDATA=$local
$prefix=Join-Path $local 'ai-commander'
$global:PromptCount=0;$global:DownloadCount=0;$global:BrokerCount=0
function Read-Host{
    param([string]$Prompt,[switch]$AsSecureString)
    if($AsSecureString -or $Prompt -cne 'Type INSTALL to approve this exact local operation' -or $global:PromptCount -ne 0){throw 'unexpected duplicate ordinary prompt'}
    $global:PromptCount++;return 'INSTALL'
}
function Invoke-WebRequest{
    param([string]$Uri,[switch]$UseBasicParsing,[string]$OutFile,[int]$TimeoutSec,[int]$MaximumRedirection)
    if($Uri -cne 'https://github.com/hctty27/ai-commander/releases/download/v0.2.1/ai-commander-v0.2.1-windows-x64-agent.zip' -or -not $UseBasicParsing -or $TimeoutSec -ne 120 -or $MaximumRedirection -ne 5 -or (Test-Path -LiteralPath $OutFile) -or $global:DownloadCount -ne 0){throw 'unexpected fixture package request'}
    $global:DownloadCount++
    Copy-Item -LiteralPath (Join-Path $base 'synthetic.zip') -Destination $OutFile
}
function Start-Process{
    param([string]$FilePath,[string]$Verb,[string[]]$ArgumentList,[string]$WorkingDirectory,[switch]$PassThru)
    $system=[Environment]::GetFolderPath('System')
    if($global:BrokerCount -ne 0 -or $FilePath -cne [IO.Path]::Combine($system,'WindowsPowerShell\v1.0\powershell.exe') -or $Verb -cne 'RunAs' -or $WorkingDirectory -cne $system -or -not $PassThru -or $ArgumentList.Count -ne 3 -or $ArgumentList[0] -cne '-NoProfile' -or $ArgumentList[1] -cne '-EncodedCommand' -or $ArgumentList[2].Length -gt 28000){throw 'unexpected elevation broker request'}
    $global:BrokerCount++
    # Test-only data handoff; do NOT execute ordinary supplied encoded code.
    [IO.File]::WriteAllText((Join-Path $base 'handoff.tmp'),$ArgumentList[2],[Text.UTF8Encoding]::new($false))
    [IO.File]::Move((Join-Path $base 'handoff.tmp'),(Join-Path $base 'handoff.txt'))
    return Microsoft.PowerShell.Management\Start-Process -FilePath $FilePath -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f (Join-Path $base 'wait.ps1')),('"{0}"' -f (Join-Path $base 'broker-result.txt'))) -WorkingDirectory $base -PassThru
}
$failed=$false
try{
    $out=(& (Join-Path $base 'approved.ps1') 6>&1|Out-String)
    Add-Content -LiteralPath $report -Value ($out -replace '[A-Za-z0-9_-]{40,}','[redacted]')
    if($global:PromptCount -ne 1 -or $global:DownloadCount -ne 1 -or $global:BrokerCount -ne 1 -or -not $out.Contains('genuine standard account password') -or -not $out.Contains('Verified native OS-user readiness probe completed and stopped.') -or -not $out.Contains('trusted helper reported the exact ordinary-account startup task running')){throw 'ordinary one-click lifecycle did not match exact consent/readiness/start boundary'}
    Write-Output 'PASS actual wrapper one local prompt, one mock archive transfer, exact native readiness-stop and one broker handoff'
    [IO.File]::WriteAllText((Join-Path $base 'wrapper-done.txt'),'exact wrapper completed')
}catch{Add-Content -LiteralPath $report -Value ('FAIL '+($_.Exception.Message -replace '[A-Za-z0-9_-]{40,}','[redacted]'));$failed=$true}
finally{
    # Never delete an installation from an active task. Parent authorizes
    # cleanup only after exact owner stop and task absence.
    $end=[DateTime]::UtcNow.AddSeconds(120)
    while(-not(Test-Path -LiteralPath (Join-Path $base 'task-stopped.txt')) -and [DateTime]::UtcNow -lt $end){Start-Sleep -Milliseconds 100}
    if(Test-Path -LiteralPath (Join-Path $base 'task-stopped.txt')){
        if(Test-Path -LiteralPath $prefix){Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction Stop}
        if(Test-Path -LiteralPath $prefix){throw 'ordinary private prefix retained'}
        Write-Output 'PASS exact ordinary owner fixture cleanup'
    }else{$failed=$true}
}
if($failed){exit 1};exit 0
'@
    $workerPath=Join-Path $base 'worker.ps1'
    [IO.File]::WriteAllText($workerPath,$body.Replace('__BASE__',$base).Replace('__SID__',$sid),[Text.UTF8Encoding]::new($true))
    $workerOut=Join-Path $base 'worker.out';$workerErr=Join-Path $base 'worker.err'
    $worker=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -LoadUserProfile -WorkingDirectory $base -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $workerPath)) -RedirectStandardOutput $workerOut -RedirectStandardError $workerErr -PassThru
    $null=$worker.Handle
    Wait-File (Join-Path $base 'handoff.txt') 100 $worker
    # Verify static trusted bootstrap text, extract only its bounded JSON
    # data; never evaluate the ordinary user's encoded command as admin.
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($repoScript,[ref]$tokens,[ref]$errors)
    if($errors.Count){throw ($errors|Out-String)}
    $assign=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq '$fixedBootstrap'},$true))
    if($assign.Count -ne 1){throw 'expected one fixed reviewed bootstrap'}
    $constant=@($assign[0].Right.FindAll({param($n)$n -is [Management.Automation.Language.StringConstantExpressionAst]},$true))
    if($constant.Count -ne 1){throw 'fixed bootstrap is not constant data'}
    $fixed=[string]$constant[0].Value
    $bt=$null;$be=$null
    [Management.Automation.Language.Parser]::ParseInput($fixed,[ref]$bt,[ref]$be)|Out-Null
    if($be.Count){throw ($be|Out-String)}
    Assert $true 'exact protected elevated bootstrap syntax parsed independently'
    $encoded=[IO.File]::ReadAllText((Join-Path $base 'handoff.txt'))
    if($encoded.Length -gt 28000){throw 'oversized broker plan'}
    $command=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
    $suffix=[Environment]::NewLine+$fixed
    if(-not $command.EndsWith($suffix,[StringComparison]::Ordinal)){throw 'broker bootstrap bytes differ from reviewed source'}
    $prefixCode=$command.Substring(0,$command.Length-$suffix.Length)
    $matches=[regex]::Matches($prefixCode,'[A-Za-z0-9+/=]{100,}')
    if($matches.Count -ne 1){throw 'unexpected broker plan encoding'}
    $encodedData=$matches[0].Value
    $expectedPrefix='$ErrorActionPreference=''Stop''; $env:PSModulePath=[IO.Path]::Combine($PSHOME,''Modules''); $env:Path=[Environment]::GetFolderPath(''System''); [IO.Directory]::SetCurrentDirectory([Environment]::GetFolderPath(''System'')); $plan=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('''+$encodedData+'''))|ConvertFrom-Json)'
    if($prefixCode -cne $expectedPrefix){throw 'broker fixed plan prefix changed'}
    $plan=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encodedData))|ConvertFrom-Json
    $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
    $localPrefix=Join-Path $profile.LocalPath 'AppData\Local\ai-commander'
    $canonicalPrefix='\\?\'+$localPrefix;$canonicalImage=$canonicalPrefix+'\agent.exe'
    Assert (@($plan.PSObject.Properties).Count -eq 11 -and $plan.Url -ceq 'https://github.com/hctty27/ai-commander/releases/download/v0.2.1/ai-commander-v0.2.1-windows-x64-agent.zip' -and $plan.DefinitionHash -cmatch '^[a-f0-9]{64}$' -and $plan.OwnerSid -ceq $sid -and $plan.Prefix -ceq $canonicalPrefix -and $plan.ArchiveHash -ceq $archiveHash -and $plan.ArchiveLength -eq $archiveLength -and $plan.AgentHash -ceq $agentHash -and $plan.HelperHash -ceq $helperHash -and $plan.LaunchHash -cmatch '^[a-f0-9]{64}$' -and $plan.PairHash -cmatch '^[a-f0-9]{64}$') 'exact ordinary approved data plan, image/helper/archive and private receipt pins'
    $sha=[Security.Cryptography.SHA256]::Create();try{$id=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid+'|'+$canonicalPrefix))).Replace('-','').Substring(0,24)}finally{$sha.Dispose()}
    $taskName="AI-Commander-Boot-$id";$svc=New-Object -ComObject Schedule.Service;$svc.Connect();$folder=$svc.GetFolder('\')
    Assert (-not(@($folder.GetTasks(1)|ForEach-Object {$_.Name}) -contains $taskName)) 'no prior exact synthetic task'
    # Test fixture may grant only this freshly created disposable SID's batch
    # logon right, and restores exact prior rights; product helper never grants.
    Add-Type -Path (Resolve-Path 'tests/windows_boot_task_test_rights.cs')
    $priorRights=@([SyntheticLogonRights]::Rights($user,$sid))
    $batch=[SyntheticLogonRights]::Logon($user,$sid,$cred.Password,4)
    if($batch -eq 1385 -and $priorRights -notcontains 'SeBatchLogonRight' -and $priorRights -notcontains 'SeDenyBatchLogonRight'){
        $batchGranted=$true;[SyntheticLogonRights]::ChangeBatchRight($user,$sid,$true)
        $batch=[SyntheticLogonRights]::Logon($user,$sid,$cred.Password,4)
    }
    Assert ($batch -eq 0) 'actual batch logon allowed for disposable ordinary SID only'
    # Simulate only the archive transport and UAC UI; actual admin scheduler
    # helper from independently verified synthetic ZIP bytes executes here.
    $adminId=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $stage=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('AI-Commander-Fixture-'+$nonce)
    $security=[Security.AccessControl.DirectorySecurity]::new();$security.SetOwner($adminId);$security.SetAccessRuleProtection($true,$false)
    $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($who in @($adminId,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){$security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($who,'FullControl',$inherit,[Security.AccessControl.PropagationFlags]::None,'Allow'))}
    if(Test-Path -LiteralPath $stage){throw 'protected fixture stage collision'}
    [IO.Directory]::CreateDirectory($stage,$security)|Out-Null
    $stageAcl=[IO.Directory]::GetAccessControl($stage)
    Assert ($stageAcl.AreAccessRulesProtected -and $stageAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $adminId.Value -and @($stageAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])).Count -eq 2) 'protected test admin stage'
    $stageZip=Join-Path $stage 'package.zip';Copy-Item -LiteralPath $zip -Destination $stageZip
    Assert ((Digest $stageZip) -ceq $archiveHash -and (Get-Item -LiteralPath $stageZip).Length -eq $archiveLength) 'independently verified synthetic package bytes'
    $archive=[IO.Compression.ZipFile]::OpenRead($stageZip)
    $registration=Join-Path $stage 'windows-os-user-boot-task.ps1'
    try{$entry=@($archive.Entries|Where-Object {$_.FullName -ceq 'windows-os-user-boot-task.ps1'});if($entry.Count -ne 1){throw 'unexpected helper member'};[IO.Compression.ZipFileExtensions]::ExtractToFile($entry[0],$registration,$false)}finally{$archive.Dispose()}
    Assert ((Digest $registration) -ceq $helperHash) 'actual reviewed helper extracted into protected stage'
    $definition=Join-Path $stage 'boot.xml';[IO.File]::WriteAllText($definition,[string]$plan.DefinitionXml,$utf8)
    Assert ((Digest $definition) -ceq $plan.DefinitionHash) 'exact selected task definition digest'
    $global:CredentialPrompts=0
    & {
        function Read-Host {
            param([string]$Prompt,[switch]$AsSecureString)
            if(-not $AsSecureString -or $Prompt -cne "Password for $env:COMPUTERNAME\$user (local Task Scheduler only)" -or $global:CredentialPrompts -ne 0){throw 'unexpected duplicate/elevated helper prompt'}
            $global:CredentialPrompts++
            return $cred.Password.Copy()
        }
        & $registration -Definition $definition -Sha256 $agentHash -ApprovedOwnerSid $sid -ApprovedDefinitionHash $plan.DefinitionHash -ApprovedLaunchHash $plan.LaunchHash -ApprovedPairHash $plan.PairHash
    }
    $taskCreated=$true
    Assert ($global:CredentialPrompts -eq 1) 'exactly one necessary synthetic local account password prompt, no redundant YES'
    $task=$folder.GetTask($taskName);Task-Exact $task $sid $canonicalPrefix $canonicalImage
    Assert ($task.State -eq 4) 'actual task running'
    Wait-File (Join-Path $mockDir 'resume-ready') 30 $mock
    $runtimes=@(Get-CimInstance Win32_Process -Filter "Name='agent.exe'"|Where-Object {$_.ExecutablePath -ieq (Join-Path $localPrefix 'agent.exe') -or $_.ExecutablePath -ceq $canonicalImage})
    Assert ($runtimes.Count -eq 1) 'one actual resumed native process for exact installation'
    $owner=Invoke-CimMethod -InputObject $runtimes[0] -MethodName GetOwnerSid
    Assert ($owner.Sid -ceq $sid) 'actual resumed process token exact ordinary SID'
    [IO.File]::WriteAllText((Join-Path $base 'broker-result.txt'),'EXACT TASK RUNNING AND AUTHENTICATED',$utf8)
    Wait-File (Join-Path $base 'wrapper-done.txt') 30 $worker
    [IO.File]::WriteAllText((Join-Path $mockDir 'owner-revoke'),'synthetic owner revoke',$utf8)
    $end=[DateTime]::UtcNow.AddSeconds(30)
    do{$task=$folder.GetTask($taskName);$stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw|ConvertFrom-Json;if($task.State -eq 3 -and $task.LastTaskResult -eq 0 -and @($stats.runtime[1].frames) -contains 'resume_closed'){break};Start-Sleep -Milliseconds 200}while([DateTime]::UtcNow -lt $end)
    Task-Exact $task $sid $canonicalPrefix $canonicalImage
    Assert ($task.State -eq 3 -and $task.LastTaskResult -eq 0 -and $stats.start -eq 1 -and $stats.poll -eq 2 -and $stats.unexpected -eq 0 -and @($stats.dormant).Count -eq 4 -and @($stats.runtime).Count -eq 2 -and $stats.runtime[0].name -ceq 'probe' -and @($stats.runtime[0].frames) -contains 'probe_close' -and $stats.runtime[1].name -ceq 'resume' -and $stats.runtime[1].jobs -eq 1 -and @($stats.runtime[1].frames) -contains 'resume_closed') 'actual probe stopped, resumed task authenticated and read, owner revoke stopped cleanly without reconnect/re-pair'
    $folder.DeleteTask($taskName,0);$taskCreated=$false
    Assert (-not(@($folder.GetTasks(1)|ForEach-Object {$_.Name}) -contains $taskName)) 'exact stopped fixture task removed'
    [IO.File]::WriteAllText((Join-Path $base 'task-stopped.txt'),'exact stopped task absent',$utf8)
    if(-not $worker.WaitForExit(30000)){throw 'ordinary owner cleanup deadline'}
    $worker.WaitForExit();$out=@(Get-Content -LiteralPath $workerOut);$out|Write-Output
    Assert ($null -ne $worker.ExitCode -and $worker.ExitCode -eq 0 -and $out -ccontains 'PASS exact ordinary owner fixture cleanup') 'actual wrapper completion and exact owner cleanup'
}catch{$failure=$_.Exception.Message;Write-Output ('FAIL '+$failure)}
finally{
    if($mockDir -and (Test-Path -LiteralPath $mockDir) -and -not(Test-Path -LiteralPath (Join-Path $mockDir 'owner-revoke'))){[IO.File]::WriteAllText((Join-Path $mockDir 'owner-revoke'),'synthetic owner revoke',$utf8)}
    if($taskName -and $folder){
        $task=$null
        try{$task=$folder.GetTask($taskName)}catch{if($_.Exception.HResult -ne -2147024894){throw}}
        if($task){
            $end=[DateTime]::UtcNow.AddSeconds(20)
            do{$task=$folder.GetTask($taskName);if($task.State -eq 3){break};Start-Sleep -Milliseconds 200}while([DateTime]::UtcNow -lt $end)
            if($task.State -eq 3){Task-Exact $task $sid $canonicalPrefix $canonicalImage;$folder.DeleteTask($taskName,0);$task=$null}
            else{throw 'exact synthetic task still active; refusing force stop/delete'}
        }
    }
    if(Test-Path -LiteralPath $base){
        if(-not(Test-Path -LiteralPath (Join-Path $base 'broker-result.txt'))){[IO.File]::WriteAllText((Join-Path $base 'broker-result.txt'),'FAILED',$utf8)}
        if(-not(Test-Path -LiteralPath (Join-Path $base 'task-stopped.txt'))){[IO.File]::WriteAllText((Join-Path $base 'task-stopped.txt'),'exact stopped task absent',$utf8)}
    }
    if($worker -and -not $worker.HasExited){if(-not $worker.WaitForExit(30000)){throw 'ordinary fixture worker did not stop normally'}}
    if($mock -and -not $mock.HasExited){$mock.Kill();[void]$mock.WaitForExit(10000)}
    if(Test-Path -LiteralPath (Join-Path $base 'ordinary-report.txt')){Get-Content -LiteralPath (Join-Path $base 'ordinary-report.txt')}
    if($mockDir -and (Test-Path -LiteralPath (Join-Path $mockDir 'stats.json'))){Get-Content -LiteralPath (Join-Path $mockDir 'stats.json')}
    if($stage -and (Test-Path -LiteralPath $stage)){Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop}
    if($sid){
        if($batchGranted){[SyntheticLogonRights]::ChangeBatchRight($user,$sid,$false);Assert ((@([SyntheticLogonRights]::Rights($user,$sid)|Sort-Object)-join '|') -ceq (@($priorRights|Sort-Object)-join '|')) 'exact temporary disposable batch right removed'}
        # Known hosted profile retention is a real gate. No forced hive unload,
        # no broader profile cleanup. If loaded, report rather than retry blindly.
        $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
        $profileBlocked=$false
        if($profile){
            if($profile.Loaded -or $profile.Special){$profileBlocked=$true;Write-Output 'Fixture profile retained/loaded; no force unload attempted'}
            else{try{$profile|Remove-CimInstance -ErrorAction Stop}catch{$profileBlocked=$true;Write-Output 'Fixture normal profile cleanup refused'}}
        }
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction Stop
        Assert (-not(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue)) 'exact disposable account removed'
        if($profileBlocked -or (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")){$failure='synthetic profile retained; no force unload attempted'}else{Write-Output 'PASS exact disposable profile removed'}
    }
    if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop}
    Assert (-not(Test-Path -LiteralPath $base)) 'exact disposable fixture removed'
}
if($failure){throw $failure}
