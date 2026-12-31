param([Parameter(Mandatory=$true)][string]$Agent,[string]$Baseline,[string]$BenchmarkOutput,[string]$BaselineVersion="v0.3.10",[string]$CandidateVersion="v0.3.11",[string]$FileTransferTls,[string]$TransferHarness,[switch]$TransferBenchmark,[switch]$SharedSpaceProof,[switch]$SharedSpaceOnly,[string]$OldSharedAgent)
$ErrorActionPreference='Stop'
if (-not $env:GITHUB_ACTIONS -or -not $env:RUNNER_TEMP) { throw 'CI runner required' }
if ($Baseline -and ($FileTransferTls -or $TransferHarness -or $TransferBenchmark)) { throw 'fixture proof modes are mutually exclusive' }
if ($TransferBenchmark -and -not $TransferHarness) { throw 'transfer benchmark harness required' }
if ($SharedSpaceProof -and (-not $FileTransferTls -or -not $TransferHarness -or $TransferBenchmark -or $Baseline)) { throw 'shared WSS fixture requires native Agent, TLS and exact native harness' }
if ($SharedSpaceOnly -and -not $SharedSpaceProof) { throw 'shared-only mode requires the actual shared WSS proof' }
if ($OldSharedAgent -and -not $SharedSpaceProof) { throw 'old shared Agent fixture requires native WSS proof' }
$nonce=[Guid]::NewGuid().ToString('N')
$fixture=Join-Path "$env:SystemDrive\" ("aic-native-local-"+$nonce)
$userName="aic"+$nonce.Substring(0,12)
$account=$null
$child=$null
try {
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $pw=ConvertTo-SecureString ([Convert]::ToBase64String($bytes)+'!aA1') -AsPlainText -Force
    $account=New-LocalUser -Name $userName -Password $pw -AccountNeverExpires -Description 'Disposable AI Commander native local stdio proof'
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
    $target=Join-Path $fixture 'target\debug'
    $tests=Join-Path $fixture 'tests'
    New-Item -ItemType Directory -Path $target,$tests | Out-Null
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Agent) -Destination (Join-Path $target 'agent.exe')
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath 'tests/local_stdio_native_windows.py') -Destination (Join-Path $tests 'local_stdio_native_windows.py')
    if ($Baseline) {
        if (-not $BenchmarkOutput -or $BaselineVersion -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$' -or $CandidateVersion -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') { throw 'benchmark version/output missing or invalid' }
        $baselineDir=Join-Path $fixture 'baseline'
        New-Item -ItemType Directory -Path $baselineDir | Out-Null
        Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Baseline) -Destination (Join-Path $baselineDir 'agent.exe')
        Copy-Item -LiteralPath (Resolve-Path -LiteralPath 'tests/windows_mcp_benchmark.py') -Destination (Join-Path $tests 'windows_mcp_benchmark.py')
        [IO.File]::WriteAllLines((Join-Path $fixture 'benchmark-mode'),[string[]]@($BaselineVersion,$CandidateVersion))
    }
    if ($FileTransferTls) {
        Copy-Item -LiteralPath (Resolve-Path -LiteralPath 'tests/file_transfer_runtime.py') -Destination (Join-Path $tests 'file_transfer_runtime.py')
        Copy-Item -LiteralPath (Resolve-Path -LiteralPath 'tests/tls_fixture.py') -Destination (Join-Path $tests 'tls_fixture.py')
        $tlsDir=Join-Path $fixture 'transfer-tls'
        New-Item -ItemType Directory -Path $tlsDir | Out-Null
        foreach ($leaf in @('transfer-ca.pem','transfer-leaf.pem','transfer-leaf.key')) {
            Copy-Item -LiteralPath (Resolve-Path -LiteralPath (Join-Path $FileTransferTls $leaf)) -Destination (Join-Path $tlsDir $leaf)
        }
        [IO.File]::WriteAllText((Join-Path $fixture 'file-transfer-mode'),'isolated native TLS fixture')
    }
    if ($TransferHarness) {
        Copy-Item -LiteralPath (Resolve-Path -LiteralPath $TransferHarness) -Destination (Join-Path $target 'file-transfer-tests.exe')
        [IO.File]::WriteAllText((Join-Path $fixture 'file-transfer-harness-mode'),'exact native test executable')
        if ($TransferBenchmark) { [IO.File]::WriteAllText((Join-Path $fixture 'file-transfer-benchmark-mode'),'explicit release proof') }
    }
    if ($SharedSpaceProof) {
        Copy-Item -LiteralPath (Resolve-Path -LiteralPath 'tests/windows_shared_space_runtime.py') -Destination (Join-Path $tests 'windows_shared_space_runtime.py')
        if ($OldSharedAgent) {
            if ((Get-FileHash -LiteralPath $OldSharedAgent -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'f6adbe1ca69dd2976cd270f789ab461f7bea125fef7261e8bcbd9413b2577300') { throw 'signed prior Windows Agent pin mismatch' }
            Copy-Item -LiteralPath (Resolve-Path -LiteralPath $OldSharedAgent) -Destination (Join-Path $target 'old-shared-agent.exe')
        }
        [IO.File]::WriteAllText((Join-Path $fixture 'shared-space-proof-mode'),'isolated ordinary native WSS proof')
        if ($SharedSpaceOnly) { [IO.File]::WriteAllText((Join-Path $fixture 'shared-space-only'),'production-profile shared WSS proof') }
    }
    # Ordinary token must really be refused a synthetic other-owner file.
    $denied=Join-Path $fixture 'denied.txt'
    [IO.File]::WriteAllText($denied,'SYNTHETIC ACL DENIED')
    $controller=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($controller)
    $acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($controller,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))
    [IO.File]::SetAccessControl($denied,$acl)
    # The first real ordinary-account probe could not read the hosted tool
    # cache. Copy only the selected setup-python runtime into this disposable
    # synthetic fixture; never change the hosted installation's permissions.
    $source=[IO.Path]::GetFullPath($env:pythonLocation).TrimEnd('\')
    $cache=Join-Path "$env:SystemDrive\" 'hostedtoolcache\windows\Python'
    if (-not $source.StartsWith(($cache+'\'),[StringComparison]::OrdinalIgnoreCase) -or $source.Substring($cache.Length+1) -notmatch '^3\.12\.[0-9]+\\x64$') { throw 'unrecognized setup-python runtime directory' }
    $sourceExe=Join-Path $source 'python.exe'
    $sourceDll=Join-Path $source 'python312.dll'
    if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf) -or -not (Test-Path -LiteralPath $sourceDll -PathType Leaf)) { throw 'exact setup-python runtime missing' }
    $runtime=Join-Path $fixture 'python-runtime'
    New-Item -ItemType Directory -Path $runtime | Out-Null
    $files=@(Get-ChildItem -LiteralPath $source -File -Force | Where-Object {$_.Name -eq 'python.exe' -or $_.Name -in @('python3.dll','python312.dll') -or $_.Name -like 'vcruntime*.dll'})
    foreach ($item in $files) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'unexpected linked Python runtime file' }
        Copy-Item -LiteralPath $item.FullName -Destination $runtime
    }
    $lib=Join-Path $source 'Lib'
    $native=Join-Path $source 'DLLs'
    foreach ($dir in @($lib,$native)) {
        $d=Get-Item -LiteralPath $dir
        if (-not $d.PSIsContainer -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'unexpected Python runtime directory' }
    }
    $destLib=Join-Path $runtime 'Lib'
    New-Item -ItemType Directory -Path $destLib | Out-Null
    foreach ($item in @(Get-ChildItem -LiteralPath $lib -Force | Where-Object {$_.Name -notin @('site-packages','__pycache__','test','idlelib','tkinter','ensurepip','venv')})) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'unexpected linked stdlib entry' }
        if ($item.PSIsContainer -and @(Get-ChildItem -LiteralPath $item.FullName -Force -Recurse | Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count -ne 0) { throw 'unexpected linked stdlib descendant' }
        Copy-Item -LiteralPath $item.FullName -Destination $destLib -Recurse
    }
    if (@(Get-ChildItem -LiteralPath $native -Recurse -Force | Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count -ne 0) { throw 'unexpected linked native stdlib entry' }
    Copy-Item -LiteralPath $native -Destination $runtime -Recurse
    $python=Join-Path $runtime 'python.exe'
    foreach ($leaf in @('python.exe','python312.dll')) {
        if ((Get-FileHash -LiteralPath (Join-Path $source $leaf) -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath (Join-Path $runtime $leaf) -Algorithm SHA256).Hash) { throw 'copied Python runtime digest mismatch' }
    }
    if (Test-Path -LiteralPath (Join-Path $destLib 'site-packages')) {throw 'unexpected third-party Python packages in fixture'}
    Write-Output 'PASS exact hosted Python runtime image and DLL copied into disposable fixture without source ACL changes'
    $body=@'
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if ($identity.User.Value -cne '__SID__' -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'not expected ordinary Windows account' }
Write-Output 'PASS actual ordinary synthetic SID and non-administrator token'
$lab='__FIXTURE__'
$python='__PYTHON__'
# Resolve actual loaded synthetic profile, never inherited runner USERPROFILE.
$actualProfile=[Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
$expected=Join-Path (Join-Path "$env:SystemDrive\" 'Users') '__USER__'
if (-not $actualProfile -or -not (Test-Path -LiteralPath $actualProfile -PathType Container) -or [IO.Path]::GetFullPath($actualProfile).TrimEnd('\') -ine $expected) {throw 'actual synthetic personal profile unavailable'}
Write-Output 'PASS actual current ordinary account personal profile verified'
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
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'copied Python runtime unavailable under standard token' }
    Write-Output 'PASS isolated fixture home/temp, no cloud configuration, no usable proxy'
    if (Test-Path -LiteralPath (Join-Path $lab 'benchmark-mode')) {
        $versions=@(Get-Content -LiteralPath (Join-Path $lab 'benchmark-mode'))
        if ($versions.Count -ne 2) { throw 'benchmark version pair missing' }
        & $python -I -B (Join-Path $lab 'tests\windows_mcp_benchmark.py') --baseline-version $versions[0] --candidate-version $versions[1] --exe (Join-Path $lab 'target\debug\agent.exe') --baseline (Join-Path $lab 'baseline\agent.exe') --rounds 20 --launches 3 --output (Join-Path $lab 'benchmark.json')
        if ($LASTEXITCODE -ne 0) { throw 'paired benchmark fixture returned failure' }
        Write-Output 'PASS actual ordinary-account same-host release benchmark'
    } elseif (Test-Path -LiteralPath (Join-Path $lab 'file-transfer-mode')) {
        if (Test-Path -LiteralPath (Join-Path $lab 'shared-space-proof-mode')) {
            $env:NO_PROXY='127.0.0.1'
            $oldShared=@()
            $oldSharedPath=Join-Path $lab 'target\debug\old-shared-agent.exe'
            if (Test-Path -LiteralPath $oldSharedPath) {$oldShared=@('--old-agent',$oldSharedPath)}
            & $python -I -B (Join-Path $lab 'tests\windows_shared_space_runtime.py') (Join-Path $lab 'target\debug\agent.exe') --tls-dir (Join-Path $lab 'transfer-tls') --harness (Join-Path $lab 'target\debug\file-transfer-tests.exe') @oldShared
            if ($LASTEXITCODE -ne 0) { throw 'actual ordinary-account shared WSS fixture returned failure' }
        }

        if (-not (Test-Path -LiteralPath (Join-Path $lab 'shared-space-only'))) {
            # Run the actual local MCP entry point with the same isolated ordinary
            # account before the independent TLS transfer fixture; it cleans its
            # real-profile synthetic controls before entering the next proof.
            & $python -I -B (Join-Path $lab 'tests\local_stdio_native_windows.py') $actualProfile '__SID__' (Join-Path $lab 'denied.txt')
            if ($LASTEXITCODE -ne 0) { throw 'local stdio compatibility fixture returned failure' }
            $env:NO_PROXY='127.0.0.1'
            & $python -I -B (Join-Path $lab 'tests\file_transfer_runtime.py') (Join-Path $lab 'target\debug\agent.exe') --tls-dir (Join-Path $lab 'transfer-tls') --denied-source (Join-Path $lab 'denied.txt')
            if ($LASTEXITCODE -ne 0) { throw 'file transfer runtime fixture returned failure' }
        }
    } elseif (-not (Test-Path -LiteralPath (Join-Path $lab 'file-transfer-harness-mode'))) {
        & $python -I -B (Join-Path $lab 'tests\local_stdio_native_windows.py') $actualProfile '__SID__' (Join-Path $lab 'denied.txt')
        if ($LASTEXITCODE -ne 0) { throw 'local stdio fixture returned failure' }
    }
    if ((Test-Path -LiteralPath (Join-Path $lab 'file-transfer-harness-mode')) -and -not (Test-Path -LiteralPath (Join-Path $lab 'shared-space-only'))) {
        $transferHarness=Join-Path $lab 'target\debug\file-transfer-tests.exe'
        function RunTransferHarness([string]$Filter,[bool]$Bench) {
            $out=Join-Path $private 'transfer-harness.stdout'
            $err=Join-Path $private 'transfer-harness.stderr'
            $args=@($Filter,'--nocapture','--test-threads=1')
            if ($Bench) {$args+=@('--ignored')}
            $sw=[Diagnostics.Stopwatch]::StartNew()
            $process=Start-Process -FilePath $transferHarness -ArgumentList $args -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
            $null=$process.Handle
            [Int64]$peak=0
            [double]$cpu=0
            try {
                while (!$process.HasExited) {
                    try {
                        $process.Refresh()
                        $peak=[Math]::Max($peak,$process.PeakWorkingSet64)
                        $cpu=[Math]::Max($cpu,$process.TotalProcessorTime.TotalSeconds)
                    } catch {}
                    if ($sw.Elapsed.TotalSeconds -gt 240) { $process.Kill(); $process.WaitForExit(); throw 'disposable transfer benchmark timeout' }
                    Start-Sleep -Milliseconds 100
                }
                $process.WaitForExit()
                try {$peak=[Math]::Max($peak,$process.PeakWorkingSet64);$cpu=[Math]::Max($cpu,$process.TotalProcessorTime.TotalSeconds)}catch{}
                $lines=@(Get-Content -LiteralPath $out)+@(Get-Content -LiteralPath $err)
                $lines | Write-Output
                if ($process.ExitCode -ne 0 -or ($lines | Where-Object {$_ -match 'ordinary native fixture account required'})) {throw 'actual ordinary-account transfer harness failed or skipped'}
                if ($Bench) {Write-Output ('TRANSFER_HARNESS_RESOURCE {0}: wall_seconds={1:F3} cpu_seconds={2:F3} sampled_peak_working_set_bytes={3}' -f $Filter,$sw.Elapsed.TotalSeconds,$cpu,$peak)}
            } finally {
                if (!$process.HasExited) {$process.Kill();$process.WaitForExit()}
                Remove-Item -LiteralPath $out,$err -Force -ErrorAction SilentlyContinue
            }
        }
        RunTransferHarness 'file_transfer_kernel::tests::actual_native_binary_transfer_guarded' $false
        RunTransferHarness 'file_transfer_direct::tests' $false
        RunTransferHarness 'process::tests::actual_native_scrollback_absolute_closed_lines' $true
        Write-Output 'PASS actual ordinary-account file transfer kernel and TLS direct tests'
        if (Test-Path -LiteralPath (Join-Path $lab 'file-transfer-benchmark-mode')) {
            RunTransferHarness 'file_transfer_kernel::tests::benchmark_native_binary_10_100_1024_mib' $true
            RunTransferHarness 'file_transfer_direct::tests::benchmark_direct_10_100_1024_mib' $true
            RunTransferHarness 'file_transfer_kernel::tests::actual_v2_binary_over_one_gib' $true
            RunTransferHarness 'file_transfer_direct::tests::direct_extended_native_over_one_gib' $true
            Write-Output 'PASS actual ordinary-account release file transfer benchmarks'
        }
    }
    if (@([IO.Directory]::GetFileSystemEntries($private)).Count -ne 0) { throw 'local stdio fixture retained files after EOF' }
    Write-Output 'PASS exact ordinary-owned scratch empty after all EOF cases'
} finally {
    if (Test-Path -LiteralPath $private) { Remove-Item -LiteralPath $private -Recurse -Force }
    if (Test-Path -LiteralPath $private) { throw 'ordinary-owned scratch cleanup failed' }
}
'@
    $body=$body.Replace('__SID__',$sid).Replace('__FIXTURE__',$fixture.Replace("'","''")).Replace('__PYTHON__',$python.Replace("'","''")).Replace('__USER__',$userName)
    $parseTokens=$null;$parseErrors=$null
    $null=[System.Management.Automation.Language.Parser]::ParseInput($body,[ref]$parseTokens,[ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { foreach ($e in $parseErrors) {Write-Output ('PARSE '+$e.Extent.StartLineNumber+': '+$e.ErrorId)}; throw 'generated ordinary-account worker syntax invalid' }
    $script=Join-Path $fixture 'proof.ps1'
    [IO.File]::WriteAllText($script,$body,[Text.UTF8Encoding]::new($true))
    $out=Join-Path $fixture 'worker.stdout'
    $err=Join-Path $fixture 'worker.stderr'
    $child=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -WorkingDirectory $fixture -ArgumentList @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $script)) -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    $null=$child.Handle
    if (-not $child.WaitForExit($(if($TransferBenchmark){900000}else{360000}))) { $child.Kill();$child.WaitForExit(5000)|Out-Null;throw 'ordinary-account stdio proof timed out' }
    $child.WaitForExit()
    $lines=@(Get-Content -LiteralPath $out)
    $lines | Write-Output
    if ($child.ExitCode -ne 0) {
        if (Test-Path -LiteralPath $err) { Get-Content -LiteralPath $err -TotalCount 30 | ForEach-Object { $line=$_.ToString() -replace '[A-Za-z0-9_-]{40,}','[redacted]'; Write-Output ('WORKER '+$line.Substring(0,[Math]::Min($line.Length,300))) } }
        throw "ordinary-account stdio proof failed: $($child.ExitCode)"
    }
    if ($Baseline) {
        if (-not ($lines -contains 'PASS actual ordinary-account same-host release benchmark') -or -not (Test-Path -LiteralPath (Join-Path $fixture 'benchmark.json'))) { throw 'incomplete paired benchmark' }
        Copy-Item -LiteralPath (Join-Path $fixture 'benchmark.json') -Destination $BenchmarkOutput
    } elseif ($FileTransferTls -or $TransferHarness) {
        if ($FileTransferTls -and -not $SharedSpaceOnly -and (-not ($lines -contains 'PASS actual installed ordinary-account binary file transfer proof') -or -not ($lines -contains 'PASS original pairing retained, exact legacy and v2 native TLS sessions') -or -not ($lines -contains 'PASS exact ordinary-owned scratch empty after all EOF cases'))) { throw 'incomplete native file transfer assertions' }
        if ($TransferHarness -and -not $SharedSpaceOnly -and -not ($lines -contains 'PASS actual ordinary-account file transfer kernel and TLS direct tests')) {throw 'missing ordinary-user native direct proof'}
        if ($SharedSpaceProof -and (-not ($lines -contains 'PASS actual ordinary Windows native tray API + delegated WSS file/process, exact renew/withdraw and local revoke') -or -not ($lines -contains 'PASS actual Windows local tombstone retained after exact Cloud poll acknowledgement') -or -not ($lines -contains 'PASS actual Windows shared idle handoff refuses active process and pending consent, then closes cleanly') -or -not ($lines -contains 'PASS actual Windows shared idle handoff reconnect retains exact receipt and denies withdrawn share') -or -not ($lines -contains 'PASS old Cloud on fresh native created no shared mailbox or receipt')-or -not ($lines -contains 'PASS valid native state advertises but old Cloud without shared echo retains owner use') -or -not ($lines -contains 'PASS corrupt private shared state never advertises; owner use retained'))) { throw 'missing actual ordinary Windows shared WSS proof' }
        if ($SharedSpaceProof -and -not ($lines -contains 'PASS actual ordinary Windows owner-managed sharing: no repeat prompt and exact revocations')) { throw 'missing owner-managed no-prompt Windows proof' }
        if ($OldSharedAgent -and -not ($lines -contains 'PASS actual signed Windows v0.5.0 stopped upgrade retains original native pairing')) { throw 'missing signed old Windows pairing upgrade proof' }
        if ($SharedSpaceOnly -and -not ($lines -contains 'PASS exact ordinary-owned scratch empty after all EOF cases')) { throw 'incomplete release shared scratch cleanup' }
        if ($TransferBenchmark -and -not ($lines -contains 'PASS actual ordinary-account release file transfer benchmarks')) {throw 'missing ordinary-user release transfer benchmark'}
    } elseif (@($lines | Where-Object { $_ -like 'PASS *' }).Count -ne 26 -or -not ($lines -contains 'PASS exact ordinary-owned scratch empty after all EOF cases') -or -not ($lines -contains 'PASS native local profile synthetic control files removed')) { throw 'incomplete real stdio assertions' }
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
