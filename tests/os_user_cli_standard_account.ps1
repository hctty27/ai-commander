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
if ($identity.User.Value -ne '__SID__' -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'not the expected standard account' }
$lab='__FIXTURE__'
$agent=Join-Path $lab 'agent.exe'
$root=Join-Path $lab 'Allowed'
New-Item -ItemType Directory -Path $root | Out-Null
$sentinel=Join-Path $root 'sentinel.txt'
[IO.File]::WriteAllText($sentinel,'unchanged')
$state=Join-Path $lab 'AbsentState'
$prefix=Join-Path $lab 'AbsentPrefix'
$hash=(Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.Start()
try {
    $origin='http://127.0.0.1:'+([Net.IPEndPoint]$listener.LocalEndpoint).Port+'/'
    $pair=@('--access-mode','os-user','--confirm-os-user-access')
    $commands=@(
        ,@('install','--prefix',$prefix,'--sha256',$hash,'--relay',$origin,'--root',$root,'--name','synthetic')
        ,@($origin,$root,'synthetic','--state-dir',$state)
        ,@('logout',$origin,$root,'--state-dir',$state)
    )
    $cases=@(
        @{extra=$pair;message='OS-user access is not enabled'},
        @{extra=$pair+@('--allow-write');message='must not be combined'},
        @{extra=$pair+@('--allow-command','echo synthetic');message='must not be combined'},
        @{extra=$pair+@('--review-command','echo synthetic');message='must not be combined'},
        @{extra=$pair+@('--allow-root-read',$root);message='must not be combined'},
        @{extra=$pair+@('--allow-root-write',$root);message='must not be combined'},
        @{extra=@('--access-mode','os-user');message='must be supplied together'},
        @{extra=@('--confirm-os-user-access');message='must be supplied together'},
        @{extra=@('--access-mode','unknown','--confirm-os-user-access');message='requires exactly os-user'}
    )
    $count=0
    foreach ($command in $commands) {
        foreach ($case in $cases) {
            $argv=@($command)+@($case.extra)
            $stdout=Join-Path $lab 'agent.stdout'
            $stderr=Join-Path $lab 'agent.stderr'
            $quoted=@($argv | ForEach-Object { '"' + $_ + '"' })
            $proc=Start-Process -FilePath $agent -ArgumentList $quoted -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
            $null=$proc.Handle
            if (-not $proc.WaitForExit(5000)) {
                $proc.Kill()
                $proc.WaitForExit(5000) | Out-Null
                throw 'actual CLI refusal timed out'
            }
            $code=$proc.ExitCode
            $text=(Get-Content -LiteralPath $stdout -Raw)+(Get-Content -LiteralPath $stderr -Raw)
            if ($code -eq 0 -or -not $text.Contains($case.message)) { throw "unexpected CLI result: $code $text" }
            if ((Test-Path -LiteralPath $prefix) -or (Test-Path -LiteralPath $state) -or $listener.Pending() -or [IO.File]::ReadAllText($sentinel) -ne 'unchanged') { throw 'unexpected state mutation or relay connect' }
            $count++
        }
    }
    if ($count -ne 27 -or (Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash -ne $hash) { throw 'fixture assertion count or binary changed' }
    "PASS 27 actual standard-account CLI refusals; no filesystem mutation or relay connection" | Set-Content -LiteralPath (Join-Path $lab 'report.txt')
} finally { $listener.Stop() }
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
