param([Parameter(Mandatory=$true)][string]$Example)
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-local-stdio-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$account=$null
$child=$null
try {
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
    $account=New-LocalUser -Name $userName -Password $pw -AccountNeverExpires -Description 'Disposable AI Commander local stdio proof'
    $sid=$account.SID.Value
    $users=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if (-not (Get-LocalGroupMember -Group $users.Name | Where-Object {$_.SID.Value -eq $sid})) { Add-LocalGroupMember -Group $users.Name -Member $account }
    $admins=Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if (Get-LocalGroupMember -Group $admins.Name | Where-Object {$_.SID.Value -eq $sid}) { throw 'unexpected administrator membership' }
    $credential=[Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$userName",$pw)
    $pw=$null
    New-Item -ItemType Directory -Path $fixture | Out-Null
    & icacls.exe $fixture /grant "*$($sid):(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'fixture ACL grant failed' }
    $target=Join-Path $fixture 'target\debug\examples'
    $tests=Join-Path $fixture 'tests'
    New-Item -ItemType Directory -Path $target,$tests | Out-Null
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Example) -Destination (Join-Path $target 'local_stdio_prototype.exe')
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath 'tests/local_stdio_prototype.py') -Destination (Join-Path $tests 'local_stdio_prototype.py')
    $python=(Get-Command python -CommandType Application -ErrorAction Stop).Source
    if (-not [IO.Path]::IsPathRooted($python) -or -not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'exact hosted Python executable required' }
    $body=@'
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if ($identity.User.Value -cne '__SID__' -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'not expected ordinary Windows account' }
Write-Output 'PASS actual ordinary synthetic SID and non-administrator token'
$lab='__FIXTURE__'
$python='__PYTHON__'
$private=Join-Path $lab 'ordinary-private'
New-Item -ItemType Directory -Path $private | Out-Null
$owner=[IO.Directory]::GetAccessControl($private).GetOwner([Security.Principal.SecurityIdentifier]).Value
if ($owner -cne '__SID__') { throw 'fixture scratch belongs to another account' }
try {
    # Start-Process -Credential can inherit the runner's profile, credentials,
    # environment, and module path. Do not inspect any inherited values.
    # Remove every variable except the minimal OS runtime allowlist; all home
    # and temporary paths point exclusively at the ordinary-owned fixture.
    $keep=@('SystemRoot','WINDIR','SystemDrive','ComSpec','PROCESSOR_ARCHITECTURE','PROCESSOR_ARCHITEW6432','NUMBER_OF_PROCESSORS','OS')
    foreach ($name in @([Environment]::GetEnvironmentVariables().Keys)) {
        if ($keep -notcontains [string]$name) { [Environment]::SetEnvironmentVariable([string]$name,$null,'Process') }
    }
    $env:PATH="$env:SystemRoot\System32;$env:SystemRoot"
    $env:USERPROFILE=$private
    $env:HOME=$private
    $env:LOCALAPPDATA=$private
    $env:APPDATA=$private
    $env:TEMP=$private
    $env:TMP=$private
    $env:NO_PROXY=''
    $env:ALL_PROXY='http://127.0.0.1:1'
    $env:HTTP_PROXY='http://127.0.0.1:1'
    $env:HTTPS_PROXY='http://127.0.0.1:1'
    $env:PSModulePath=Join-Path $PSHOME 'Modules'
    if (@([Environment]::GetEnvironmentVariables().Keys | Where-Object { $_ -like 'AIC_*' }).Count -ne 0) { throw 'unexpected application environment' }
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'hosted Python unavailable under standard token' }
    Write-Output 'PASS isolated fixture home/temp, no cloud configuration, no usable proxy'
    & $python -I (Join-Path $lab 'tests\local_stdio_prototype.py')
    if ($LASTEXITCODE -ne 0) { throw 'local stdio fixture returned failure' }
    if (@([IO.Directory]::GetFileSystemEntries($private)).Count -ne 0) { throw 'local stdio fixture retained files after EOF' }
    Write-Output 'PASS exact ordinary-owned scratch empty after all EOF cases'
} finally {
    if (Test-Path -LiteralPath $private) { Remove-Item -LiteralPath $private -Recurse -Force }
    if (Test-Path -LiteralPath $private) { throw 'ordinary-owned scratch cleanup failed' }
}
'@
    $body=$body.Replace('__SID__',$sid).Replace('__FIXTURE__',$fixture.Replace("'","''")).Replace('__PYTHON__',$python.Replace("'","''"))
    $parseTokens=$null;$parseErrors=$null
    $null=[System.Management.Automation.Language.Parser]::ParseInput($body,[ref]$parseTokens,[ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw 'generated ordinary-account worker syntax invalid' }
    $script=Join-Path $fixture 'proof.ps1'
    [IO.File]::WriteAllText($script,$body,[Text.UTF8Encoding]::new($true))
    $out=Join-Path $fixture 'worker.stdout'
    $err=Join-Path $fixture 'worker.stderr'
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    $null=$child.Handle
    if (-not $child.WaitForExit(120000)) { $child.Kill();$child.WaitForExit(5000)|Out-Null;throw 'ordinary-account stdio proof timed out' }
    $child.WaitForExit()
    $lines=@(Get-Content -LiteralPath $out)
    $lines | Write-Output
    if ($child.ExitCode -ne 0) {
        if (Test-Path -LiteralPath $err) { Get-Content -LiteralPath $err -TotalCount 30 | ForEach-Object { $line=$_.ToString() -replace '[A-Za-z0-9_-]{40,}','[redacted]'; Write-Output ('WORKER '+$line.Substring(0,[Math]::Min($line.Length,300))) } }
        throw "ordinary-account stdio proof failed: $($child.ExitCode)"
    }
    if (@($lines | Where-Object { $_ -like 'PASS *' }).Count -ne 18 -or -not ($lines -contains 'PASS exact ordinary-owned scratch empty after all EOF cases')) { throw 'incomplete real stdio assertions' }
    if (Test-Path -LiteralPath (Join-Path $fixture 'ordinary-private')) {throw 'synthetic scratch retained'}
} finally {
    if ($child -and -not $child.HasExited) {$child.Kill();$child.WaitForExit(5000)|Out-Null}
    if ($account) {
        $sid=$account.SID.Value
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance
        Remove-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid))
        if (Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($sid)) -ErrorAction SilentlyContinue) {throw 'synthetic account retained'}
        if (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'") {throw 'synthetic profile retained'}
    }
    if (Test-Path -LiteralPath $fixture) {Remove-Item -LiteralPath $fixture -Recurse -Force}
    if (Test-Path -LiteralPath $fixture) {throw 'synthetic fixture retained'}
}
Write-Output 'PASS exact synthetic account/profile/fixture removed'
