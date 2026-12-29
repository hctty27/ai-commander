# Test-only exact candidate installer contract. Product pin remains disabled.
param([string]$Path='scripts/install-remote-windows-v0.3.0-candidate.ps1')
$ErrorActionPreference='Stop'
$raw=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).Path,[Text.UTF8Encoding]::new($false,$true))
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($raw,[ref]$tokens,[ref]$errors)
if($errors.Count){foreach($e in $errors){Write-Output ('PARSE '+$e.Extent.StartLineNumber+': '+$e.ErrorId+' '+$e.Message)};throw 'installer syntax invalid'}
function Assert([bool]$ok,[string]$label){if(!$ok){throw $label};Write-Output ('PASS '+$label)}
foreach($locale in @('zh','en')){
 $wrapper='& {'+[char]10+$raw+[char]10+'} -Locale '+$locale+[char]10
 $refused=$false
 try{& ([ScriptBlock]::Create($wrapper))}
 catch{
  $expected=if($locale -ceq 'zh'){'尚未批准正式 Windows 安装包'}else{'No independently approved Windows package'}
  $refused=$_.Exception.Message.Contains($expected)
 }
 Assert $refused "actual fixed locale wrapper disabled before prompt/download: $locale"
}
$bad=$false
try{& ([ScriptBlock]::Create($raw)) -Locale 'ZH'}
catch{$bad=$_.FullyQualifiedErrorId -like 'ParameterArgumentValidationError*' -and $_.Exception.Message -match 'Locale'}
Assert $bad 'strict arbitrary or mis-cased locale rejected at binding'
foreach($name in @('L','ConfirmLocalOperation')){
 $fn=@($ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -ceq $name},$true))
 if($fn.Count -ne 1){throw "unexpected exact consent helper: $name"}
 . ([ScriptBlock]::Create($fn[0].Extent.Text))
}
$global:FixturePrompts=0;$global:FixtureAnswer=$null;$global:FixtureEof=$false;$global:FixturePrompt=''
function Read-Host([string]$Prompt){
 $global:FixturePrompts++;$global:FixturePrompt=$Prompt
 if($global:FixtureEof){throw 'synthetic EOF'}
 return $global:FixtureAnswer
}
foreach($locale in @('zh','en')){
 $script:chosenLocale=$locale
 foreach($op in @('INSTALL','UPGRADE','RECOVER','REPAIR')){
  foreach($answer in @('y','Y','u','U','n','N','','UPGRADE','yes',' y ')){
   $global:FixturePrompts=0;$global:FixtureAnswer=$answer;$global:FixtureEof=$false
   $accepted=$false
   try{ConfirmLocalOperation $op;$accepted=$true}catch{}
   if($global:FixturePrompts -ne 1 -or $accepted -ne ($answer -cin @('y','Y')) -or !$global:FixturePrompt.Contains('[y/N]')){throw 'one exact y/N prompt contract mismatch'}
   if($locale -ceq 'zh' -and !$global:FixturePrompt.Contains('继续')){throw 'missing localized local prompt'}
  }
  $global:FixturePrompts=0;$global:FixtureEof=$true;$accepted=$false
  try{ConfirmLocalOperation $op;$accepted=$true}catch{}
  if($accepted -or $global:FixturePrompts -ne 1){throw 'EOF confirmation did not cancel'}
 }
}
Assert $true 'actual exact local helper one prompt, y/Y only continues with default-on web updates for every mode and both languages; u/U, n/N, empty, EOF, long word and arbitrary input cancel'
$invocations=@($ast.FindAll({param($x) $x -is [Management.Automation.Language.CommandAst] -and $x.GetCommandName() -ceq 'ConfirmLocalOperation'},$true))
Assert ($invocations.Count -eq 1) 'actual canonical script contains one explicit local operation confirmation'
$approval=$raw.IndexOf('ConfirmLocalOperation $operation')
$download=$raw.IndexOf('$stage=DownloadPackage',$approval)
$stop=$raw.IndexOf('if($existing){StopApprovedTrayAfterConsent}',$approval)
Assert ($approval -gt 0 -and $download -gt $approval -and $stop -gt $download) 'actual canonical update stages package then requests graceful stop only after local confirmation'
Assert (!$raw.Contains('Stop-Process') -and !$raw.Contains('TerminateProcess') -and !$raw.Contains('.Stop(')) 'no forced task/process termination in candidate setup'

# Render a future signed installer with entirely synthetic pins; parse but
# never execute its installation body or alter a real account/task/pairing.
$sharingFixture=Join-Path ([IO.Path]::GetTempPath()) ('aic-sharing-installer-'+[Guid]::NewGuid().ToString('N'))
try{
 $renderer=@'
import pathlib,sys
sys.path.insert(0,'.github/scripts')
from build_release_channel import WINDOWS_LEGACY,pin,render_windows
artifact={k:pin(k.encode()) for k in ('archive','agent','tray','boot_helper')}
pathlib.Path(sys.argv[1]).write_bytes(render_windows('v0.3.12',artifact,'a'*40,WINDOWS_LEGACY)[0])
'@
 & python -B -c $renderer $sharingFixture
 if($LASTEXITCODE -ne 0){throw 'failed to render synthetic future Windows installer'}
 $future=[IO.File]::ReadAllText($sharingFixture,[Text.UTF8Encoding]::new($false,$true))
 $tokens=$null;$errors=$null
 $futureAst=[Management.Automation.Language.Parser]::ParseInput($future,[ref]$tokens,[ref]$errors)
 Assert ($errors.Count -eq 0) 'actual generated future sharing installer PowerShell parses'
 foreach($name in @('L','Say','ShowOwnerSharingNotice','EnableOwnerSharingAfterConfirmation')){
   $fn=@($futureAst.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -ceq $name},$true))
   if($fn.Count -ne 1){throw "unexpected exact future installer helper: $name"}
   . ([ScriptBlock]::Create($fn[0].Extent.Text))
 }
 $calls=@($futureAst.FindAll({param($x) $x -is [Management.Automation.Language.CommandAst] -and $x.GetCommandName() -ceq 'ConfirmLocalOperation'},$true))
 Assert ($calls.Count -eq 1) 'future sharing installer retains exactly one local confirmation'
 Assert ($future.IndexOf('if($approveSharing){ShowOwnerSharingNotice}') -lt $future.IndexOf('ConfirmLocalOperation $operation')) 'new sharing disclosure precedes approval'
 Assert ($future.Contains("`$approveSharing=(`$operation -cin @('INSTALL','UPGRADE','RECOVER') -or `$pairConsent)")) 'paired no-op/startup-only repair cannot authorize new sharing'
 foreach($locale in @('zh','en')){
   $script:chosenLocale=$locale
   $notice=@(ShowOwnerSharingNotice 6>&1 | ForEach-Object {$_.ToString()}) -join ' '
   if($locale -ceq 'zh'){Assert ($notice.Contains('90 天') -and $notice.Contains('终端') -and $notice.Contains('撤销')) 'Chinese sharing cap, terminal and revocation disclosure'}
   else{Assert ($notice.Contains('90 days') -and $notice.Contains('terminal') -and $notice.Contains('revoked')) 'English sharing cap, terminal and revocation disclosure'}
 }
 function InvokeSyntheticSharingNative {
   $global:SharingNativeArgs=@($args)
   Write-Output 'PRIVATE-SENTINEL'
   $global:LASTEXITCODE=$global:SharingNativeRc
 }
 $installed='InvokeSyntheticSharingNative'
 $prefix='C:\Synthetic Account\Agent'
 $script:chosenLocale='en'
 foreach($rc in @(0,1)){
   $global:SharingNativeRc=$rc;$global:SharingNativeArgs=@();$global:FixturePrompts=0
   $out=@(EnableOwnerSharingAfterConfirmation 6>&1 3>&1|ForEach-Object {$_.ToString()}) -join ' '
   $want=if($rc -eq 0){'Verified local owner-managed sharing permission'}else{'New owner-managed sharing could not be verified'}
   Assert ($out.Contains($want) -and !$out.Contains('PRIVATE-SENTINEL') -and $global:FixturePrompts -eq 0) "native status private/nonfatal and no second prompt: $rc"
   Assert (($global:SharingNativeArgs -join '|') -ceq 'remote|--enable-owner-sharing|--confirm-owner-managed-sharing|--prefix|C:\Synthetic Account\Agent') "exact local native enrollment invocation: $rc"
 }
}finally{if(Test-Path -LiteralPath $sharingFixture){Remove-Item -LiteralPath $sharingFixture -Force}}
# The synthetic refusal intentionally sets native exit 1. All assertions
# reached this line; reset the mock status so the Actions shell wrapper does
# not mistake a verified nonfatal failure for an unsuccessful test process.
$global:LASTEXITCODE=0
