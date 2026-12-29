param([Parameter(Mandatory=$true)][string]$Agent)
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-os-user-cli-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$account=$null; $child=$null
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
    $body=@'
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if ($identity.User.Value -ne '__SID__' -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'not expected standard account' }
$lab='__FIXTURE__'
$agent=Join-Path $lab 'agent.exe'
$root=Join-Path $lab 'WorkingDirectory'
New-Item -ItemType Directory -Path $root | Out-Null
$sentinel=Join-Path $root 'sentinel.txt'
[IO.File]::WriteAllText($sentinel,'unchanged')
$prefix=Join-Path $root 'PrivateInstall'
$state=Join-Path $lab 'AbsentState'
$legacyRoot=Join-Path $lab 'LegacyRoot'
$additional=Join-Path $lab 'Additional'
$legacy1=Join-Path $lab 'Legacy1'
$legacy2=Join-Path $lab 'Legacy2'
New-Item -ItemType Directory -Path $legacyRoot,$additional | Out-Null
$hash=(Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash.ToLowerInvariant()
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.Start()
function Check([bool]$condition,[string]$label) {
    if (-not $condition) { throw $label }
}
function Invoke-Checked([string]$binary,[string[]]$argv,[bool]$success,[string]$marker) {
    $stdout=Join-Path $lab 'agent.stdout'
    $stderr=Join-Path $lab 'agent.stderr'
    $quoted=@($argv | ForEach-Object { '"' + $_ + '"' })
    $proc=Start-Process -FilePath $binary -ArgumentList $quoted -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    $null=$proc.Handle
    if (-not $proc.WaitForExit(8000)) {
        $proc.Kill()
        $proc.WaitForExit(5000) | Out-Null
        throw 'actual CLI call timed out'
    }
    $text=(Get-Content -LiteralPath $stdout -Raw)+(Get-Content -LiteralPath $stderr -Raw)
    Check ((($proc.ExitCode -eq 0) -eq $success) -and $text.Contains($marker)) ("unexpected CLI result: "+$text)
    Check (-not $listener.Pending()) 'unexpected relay connection'
    Check ([IO.File]::ReadAllText($sentinel) -ceq 'unchanged') 'sentinel changed'
}
function Check-Private([string]$path) {
    if ([IO.Directory]::Exists($path)) { $acl=[IO.Directory]::GetAccessControl($path) }
    else { $acl=[IO.File]::GetAccessControl($path) }
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Check ($owner -eq '__SID__' -and $acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq '__SID__') ("private ACL "+$path)
}
try {
    $origin='http://127.0.0.1:'+([Net.IPEndPoint]$listener.LocalEndpoint).Port+'/'
    $pair=@('--access-mode','os-user','--confirm-os-user-access')
    $install=@('install','--prefix',$prefix,'--sha256',$hash,'--relay',$origin,'--root',$root,'--name','synthetic')
    foreach ($case in @(
        @{extra=@('--access-mode','os-user');marker='must be supplied together'},
        @{extra=@('--confirm-os-user-access');marker='must be supplied together'},
        @{extra=$pair+@('--allow-write');marker='must not be combined'},
        @{extra=$pair+@('--allow-command','echo synthetic');marker='must not be combined'},
        @{extra=$pair+@('--reinstall');marker='fresh installation'}
    )) {
        Invoke-Checked $agent ($install+@($case.extra)) $false $case.marker
        Check (-not (Test-Path -LiteralPath $prefix)) 'invalid consent created prefix'
    }
    $wrong=$install.Clone()
    $wrong[4]='0'*64
    Invoke-Checked $agent ($wrong+$pair) $false 'artifact checksum mismatch'
    Check (-not (Test-Path -LiteralPath $prefix)) 'bad hash created prefix'
    Invoke-Checked $agent ($install+$pair) $true 'Verified dormant OS-user installation'
    $binary=Join-Path $prefix 'agent.exe'
    $launch=Join-Path $prefix 'launch.json'
    Check ((@([IO.Directory]::GetFileSystemEntries($prefix)).Count -eq 2) -and [IO.File]::Exists($binary) -and [IO.File]::Exists($launch)) 'unexpected dormant files'
    foreach ($p in @($prefix,$binary,$launch)) { Check-Private $p }
    Check ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -eq $hash) 'installed binary hash'
    $raw=[IO.File]::ReadAllText($launch)
    $cfg=$raw | ConvertFrom-Json
    $anchor='\\?\'+$root
    Check ($cfg.version -eq 3 -and $cfg.root -ceq $anchor -and $cfg.relay -ceq $origin -and $cfg.sha256 -eq $hash -and -not $cfg.allow_write -and -not $cfg.allow_remote_https -and @($cfg.commands).Count -eq 0) 'exact dormant launch fields'
    $receipt=$cfg.os_user_grant
    Check ($receipt.access_mode -ceq 'os-user' -and $receipt.consent_version -eq 1 -and $receipt.consent_subject -ceq ('sid:'+'__SID__') -and $receipt.cwd -ceq $anchor -and $receipt.relay_origin -ceq $origin.TrimEnd('/') -and @($receipt.PSObject.Properties).Count -eq 5) 'exact local receipt bound to actual standard SID'
    foreach ($argv in @(
        ,@('remote','--prefix',$prefix)
        ,@('remote','--resume-only','--prefix',$prefix)
        ,@('remote','--logout','--prefix',$prefix)
        ,@('service','--prefix',$prefix)
    )) { Invoke-Checked $binary $argv $false 'OS-user launch is dormant' }
    Invoke-Checked $agent @('upgrade','--prefix',$prefix,'--sha256',$hash) $false 'OS-user launch is dormant'
    Invoke-Checked $agent @('uninstall','--prefix',$prefix) $false 'OS-user launch is dormant'
    Invoke-Checked $agent ($install+$pair) $false 'installation prefix must not already exist'
    Check ([IO.File]::ReadAllText($launch) -ceq $raw) 'dormant launch changed'
    Check (-not (Test-Path -LiteralPath (Join-Path $prefix 'state'))) 'state unexpectedly created'
    Invoke-Checked $agent (@($origin,$root,'synthetic','--state-dir',$state)+$pair) $false 'OS-user access is not enabled'
    Invoke-Checked $agent (@('logout',$origin,$root,'--state-dir',$state)+$pair) $false 'OS-user access is not enabled'
    Check (-not (Test-Path -LiteralPath $state)) 'direct state created'
    foreach ($version in @(1,2)) {
        $dest=if ($version -eq 1) { $legacy1 } else { $legacy2 }
        $args=@('install','--prefix',$dest,'--sha256',$hash,'--relay',$origin,'--root',$legacyRoot,'--name','legacy')
        if ($version -eq 2) { $args+=@('--allow-root-read',$additional) }
        Invoke-Checked $agent $args $true 'Verified Windows agent installed'
        $v=[IO.File]::ReadAllText((Join-Path $dest 'launch.json')) | ConvertFrom-Json
        Check ($v.version -eq $version -and -not ($v.PSObject.Properties.Name -contains 'os_user_grant') -and (Test-Path -LiteralPath (Join-Path $dest 'state'))) 'legacy launch changed'
    }
    "PASS actual Windows standard SID dormant receipt/binary private, anchor contains prefix, lifecycle refuses without state/network; legacy v1/v2 unchanged" | Set-Content -LiteralPath (Join-Path $lab 'report.txt')
} finally {
    $listener.Stop()
    foreach ($dir in @($prefix,$legacy1,$legacy2,$state)) {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        Check (-not (Test-Path -LiteralPath $dir)) 'synthetic private prefix/state retained'
    }
}

'@
    $body=$body.Replace('__SID__',$sid).Replace('__FIXTURE__',$fixture)
    $script=Join-Path $fixture 'proof.ps1'
    [IO.File]::WriteAllText($script,$body)
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -PassThru
    $null=$child.Handle
    if (-not $child.WaitForExit(90000)) { $child.Kill(); throw 'standard-account proof timed out' }
    if ($child.ExitCode -ne 0) { throw "standard-account proof failed: $($child.ExitCode)" }
    Get-Content -LiteralPath (Join-Path $fixture 'report.txt')
} finally {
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
