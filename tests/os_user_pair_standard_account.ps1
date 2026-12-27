param([Parameter(Mandatory=$true)][string]$Agent,[switch]$Verify)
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
    if ($Verify) {$mockArgs+= 'verify'}
    $mockProc=Start-Process -FilePath $python -ArgumentList $mockArgs -PassThru
    $null=$mockProc.Handle
    $until=[DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path -LiteralPath (Join-Path $mockDir 'ready.json'))) {
        if ($mockProc.HasExited -or [DateTime]::UtcNow -ge $until) { throw 'synthetic relay failed to start' }
        Start-Sleep -Milliseconds 100
    }
    $body=@'
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if ($identity.User.Value -ne '__SID__' -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'not expected standard account' }
$lab='__FIXTURE__'
$verify='__VERIFY__' -eq 'True'
$verifyCases=@('good','legacy-ready','wrong-grant','wrong-client-nonce','invalid-server-nonce','extra-field','wrong-final-nonce','wrong-final-status','close-before-final','forbidden-upgrade','binary-challenge','oversize-challenge')
$agent=Join-Path $lab 'agent.exe'
$root=Join-Path $lab 'WorkingDirectory'
New-Item -ItemType Directory -Path $root | Out-Null
$sentinel=Join-Path $root 'sentinel.txt'
[IO.File]::WriteAllText($sentinel,'unchanged')
$hash=(Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash.ToLowerInvariant()
$ready=Get-Content -LiteralPath (Join-Path $lab 'mock\ready.json') -Raw | ConvertFrom-Json
$origin=$ready.origin
$pair=@('--access-mode','os-user','--confirm-os-user-access')
$report=Join-Path $lab 'report.txt'
function Check([bool]$condition,[string]$label) { if (-not $condition) { throw $label } }
function Invoke-Checked([string]$binary,[string[]]$argv,[bool]$success,[string]$marker='') {
    $stdout=Join-Path $lab 'agent.stdout'
    $stderr=Join-Path $lab 'agent.stderr'
    $quoted=@($argv | ForEach-Object { '"' + $_ + '"' })
    $proc=Start-Process -FilePath $binary -ArgumentList $quoted -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $null=$proc.Handle
    if (-not $proc.WaitForExit(20000)) {
        $proc.Kill()
        $proc.WaitForExit(5000) | Out-Null
        throw 'actual CLI call timed out'
    }
    $text=(Get-Content -LiteralPath $stdout -Raw)+(Get-Content -LiteralPath $stderr -Raw)
    Check ((($proc.ExitCode -eq 0) -eq $success) -and (!$marker -or $text.Contains($marker))) 'unexpected CLI status or marker'
    Check ([IO.File]::ReadAllText($sentinel) -ceq 'unchanged') 'sentinel changed'
    return @{Text=$text}
}
function Check-Private([string]$path) {
    $acl=[IO.File]::GetAccessControl($path)
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($owner -eq '__SID__' -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq '__SID__') 'pair record private owner ACL'
}
function Digest([string]$value) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($value)))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
$names=@('good','old-start','old-poll','bad-grant','bad-mode','bad-start-code','unexpected-409','reject-poll','oversize-start','redirect-start')
try {
    foreach ($name in $names) {
        $prefix=Join-Path $root $name
        $install=@('install','--prefix',$prefix,'--sha256',$hash,'--relay',$origin,'--root',$root,'--name',$name)
        $null=Invoke-Checked $agent ($install+$pair) $true 'Verified dormant OS-user installation'
        $binary=Join-Path $prefix 'agent.exe'
        $launch=Join-Path $prefix 'launch.json'
        $record=Join-Path $prefix 'os-user-pair.json'
        $raw=[IO.File]::ReadAllText($launch)
        if ($name -eq 'good') {
            $null=Invoke-Checked $agent @('remote','--pair-os-user','--prefix',$prefix) $false 'actual installed executable'
        }
        $success=$name -eq 'good'
        $out=Invoke-Checked $binary @('remote','--pair-os-user','--prefix',$prefix) $success
        $expectCode=$name -notin @('old-start','bad-mode','bad-start-code','oversize-start','redirect-start')
        Check ($out.Text.Contains('Pairing code:') -eq $expectCode) 'unexpected pairing code display'
        Check ([IO.File]::ReadAllText($launch) -ceq $raw) 'launch changed'
        Check (-not (Test-Path -LiteralPath (Join-Path $prefix 'state'))) 'state unexpectedly created'
        if ($success) {
            Check-Private $record
            $pairRaw=[IO.File]::ReadAllText($record)
            $saved=$pairRaw | ConvertFrom-Json
            $cfg=$raw | ConvertFrom-Json
            Check ($saved.version -eq 1 -and @($saved.PSObject.Properties).Count -eq 5 -and $saved.device_id -ceq $ready.device_id) 'strict pair identity/shape'
            Check (($saved.local_receipt | ConvertTo-Json -Depth 6 -Compress) -ceq ($cfg.os_user_grant | ConvertTo-Json -Depth 6 -Compress)) 'pair local receipt changed'
            Check (($saved.access_grant | ConvertTo-Json -Depth 6 -Compress) -ceq ($ready.grant | ConvertTo-Json -Depth 6 -Compress)) 'pair grant changed'
            Check ((Digest $saved.device_token) -ceq $ready.token_sha256) 'pair token hash mismatch'
            Check (-not $out.Text.Contains($saved.device_token)) 'pair credential leaked'
            $null=Invoke-Checked $binary @('remote','--pair-os-user','--prefix',$prefix) $false 'fresh dormant pairing'
            $null=Invoke-Checked $binary @('remote','--prefix',$prefix) $false 'OS-user launch is dormant'
            Check ([IO.File]::ReadAllText($record) -ceq $pairRaw) 'existing record changed'
            if ($verify) {
                $recordTime=[IO.File]::GetLastWriteTimeUtc($record)
                $acl=[IO.File]::GetAccessControl($record).Sddl
                $null=Invoke-Checked $agent @('remote','--verify-os-user','--prefix',$prefix) $false 'actual installed executable'
                foreach ($scenario in $verifyCases) {
                    $result=Invoke-Checked $binary @('remote','--verify-os-user','--prefix',$prefix) ($scenario -eq 'good')
                    Check ($result.Text.Contains('Dormant grant verified.') -eq ($scenario -eq 'good')) 'unexpected dormant verification'
                    Check (-not $result.Text.Contains($saved.device_token)) 'verification leaked credential'
                    Check ([IO.File]::ReadAllText($record) -ceq $pairRaw -and [IO.File]::ReadAllText($launch) -ceq $raw) 'verification modified receipt'
                    Check ([IO.File]::GetLastWriteTimeUtc($record) -eq $recordTime -and [IO.File]::GetAccessControl($record).Sddl -eq $acl) 'record metadata changed'
                    Check (@([IO.Directory]::GetFileSystemEntries($prefix)).Count -eq 3) 'verification retained extra files'
                    Add-Content -LiteralPath $report -Value ("PASS actual Windows standard SID dormant WSS negotiation "+$scenario)
                }
                $null=Invoke-Checked $binary @('remote','--prefix',$prefix) $false 'OS-user launch is dormant'
            }
        } else {
            Check (-not (Test-Path -LiteralPath $record)) 'invalid record persisted'
            if ($verify) {$null=Invoke-Checked $binary @('remote','--verify-os-user','--prefix',$prefix) $false}
        }
        Check (@([IO.Directory]::GetFileSystemEntries($prefix)).Count -eq $(if($success){3}else{2})) 'unexpected file or lock retained'
        Check ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -eq $hash) 'installed binary changed'
        Add-Content -LiteralPath $report -Value ("PASS actual Windows standard SID dormant pairing "+$name)
    }
} finally {
    foreach ($name in $names) {
        $prefix=Join-Path $root $name
        if (Test-Path -LiteralPath $prefix) { Remove-Item -LiteralPath $prefix -Recurse -Force }
        Check (-not (Test-Path -LiteralPath $prefix)) 'synthetic private prefix retained'
    }
}

'@
    $body=$body.Replace('__SID__',$sid).Replace('__FIXTURE__',$fixture).Replace('__VERIFY__',[string]$Verify.IsPresent)
    $script=Join-Path $fixture 'proof.ps1'
    [IO.File]::WriteAllText($script,$body)
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -PassThru
    $null=$child.Handle
    if (-not $child.WaitForExit(160000)) { $child.Kill(); throw 'standard-account proof timed out' }
    if ($child.ExitCode -ne 0) { throw "standard-account proof failed: $($child.ExitCode)" }
    Get-Content -LiteralPath (Join-Path $fixture 'report.txt')
    $stats=Get-Content -LiteralPath (Join-Path $mockDir 'stats.json') -Raw | ConvertFrom-Json
    $names=@('good','old-start','old-poll','bad-grant','bad-mode','bad-start-code','unexpected-409','reject-poll','oversize-start','redirect-start')
    if ($stats.unexpected -ne 0 -or @($stats.start.PSObject.Properties).Count -ne $names.Count -or @($stats.poll.PSObject.Properties).Count -ne 5) { throw 'unexpected relay activity' }
    foreach ($n in $names) { if ($stats.start.$n -ne 1) { throw 'incorrect start count' } }
    if ($stats.poll.good -ne 2) { throw 'incorrect pending retry count' }
    foreach ($n in @('old-poll','bad-grant','unexpected-409','reject-poll')) { if ($stats.poll.$n -ne 1) { throw 'incorrect poll count' } }
    if ($Verify) {
        $expected=@('good','legacy-ready','wrong-grant','wrong-client-nonce','invalid-server-nonce','extra-field','wrong-final-nonce','wrong-final-status','close-before-final','forbidden-upgrade','binary-challenge','oversize-challenge')
        if (@($stats.verify).Count -ne $expected.Count) {throw 'unexpected dormant verification count'}
        for ($i=0;$i -lt $expected.Count;$i++) {
            $name=$expected[$i];$actual=$stats.verify[$i]
            if ($actual.name -cne $name -or $actual.hello -ne [int]($name -ne 'forbidden-upgrade') -or $actual.confirm -ne [int]($name -in @('good','wrong-final-nonce','wrong-final-status','close-before-final'))) {throw 'incorrect dormant verification frames'}
        }
        Write-Output 'PASS exact dormant handshake frame counts and no tool dispatch; existing receipt unchanged'
    }
    Write-Output 'PASS exact start/poll/PKCE counts, no pairing network fallback; one private dormant receipt only'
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
