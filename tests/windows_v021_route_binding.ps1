# Offline exact-byte and PS5 parameter binding proof. No real installer
# execution, download, installation, pairing, device or task changes.
$ErrorActionPreference='Stop'
$path=(Resolve-Path 'scripts/install-remote-windows-v0.2.1.ps1').Path
$raw=[IO.File]::ReadAllText($path).Replace("`r`n","`n")
if($raw.Contains("`r")){throw 'Unexpected standalone CR in canonical source'}
$normal="& {`n"+$raw+"`n}`n"
$repair="& {`n"+$raw+"`n} -RepairStartup`n"
function TextSha([string]$value){
 $h=[Security.Cryptography.SHA256]::Create()
 try{return [BitConverter]::ToString($h.ComputeHash([Text.UTF8Encoding]::new($false,$true).GetBytes($value))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}
}
if((TextSha $raw) -cne '5ae5fb7cfdf22170c320ecfa5b4e3eb97613b0e89ee846e69d30020dec4922ea' -or (TextSha $normal) -cne '2de176c56905834d8359f5ad1a0673dcab88f9c1a85ad0468efa60b89223eeb5' -or (TextSha $repair) -cne 'b3c9d4f1ded0fe52ee77b1fabe221b85eb766f90aaf88522b254fa9d3d1b8670'){throw 'Exact canonical public script/wrapper bytes mismatch'}
foreach($entry in @($raw,$normal,$repair)){
 $tokens=$null;$errors=$null;$null=[Management.Automation.Language.Parser]::ParseInput($entry,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw ($errors|Out-String)}
}
# Inert fixture replaces exactly the initial no-pin gate with an early
# parameter echo. No execution reaches token, files, network or scheduler.
$gate='if($null -eq $approved){throw ''No independently approved Windows package; no prompt, download, installation or startup attempted.''}'
if(([regex]::Matches($raw,[regex]::Escape($gate))).Count -ne 1){throw 'Exact inert substitution boundary missing'}
$echo='$null=$approved; Write-Output (''AIC_REPAIR_BINDING=''+[bool]$RepairStartup); return'
$testNormal=$normal.Replace($gate,$echo)
$testRepair=$repair.Replace($gate,$echo)
$gotNormal=@(Invoke-Expression $testNormal)
$gotRepair=@(Invoke-Expression $testRepair)
if($gotNormal.Count -ne 1 -or $gotNormal[0] -cne 'AIC_REPAIR_BINDING=False' -or $gotRepair.Count -ne 1 -or $gotRepair[0] -cne 'AIC_REPAIR_BINDING=True'){throw 'Actual PS5 wrapper repair binding mismatch'}
Write-Output 'PASS exact raw, normal and repair bytes; real PS5 parsing and zero-arg versus explicit RepairStartup binding, no operation executed'
