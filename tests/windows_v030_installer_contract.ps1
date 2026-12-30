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

# Parse and execute ONLY the generated future synthetic confirmation helper.
# Never execute the generated installer body or access an actual release URL.
if($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_TEMP){
 $future=Join-Path $env:RUNNER_TEMP ('aic-warning-fixture-'+[Guid]::NewGuid().ToString('N')+'.ps1')
 try{
  @'
import sys
from pathlib import Path
sys.path.insert(0,str(Path(".github/scripts").resolve()))
from build_release_channel import pin,render_windows
artifact={name:pin(("fixture "+name).encode()) for name in ("archive","agent","tray","boot_helper")}
old=[("v0.3.0","11"*32,1024,"22"*32,1024,True)]
raw,_=render_windows("v0.4.3",artifact,"ab"*20,old)
Path(sys.argv[1]).write_bytes(raw)
'@ | python - $future
  if($LASTEXITCODE -ne 0){throw 'future synthetic installer generation failed'}
  $futureText=[IO.File]::ReadAllText($future,[Text.UTF8Encoding]::new($false,$true))
  $futureTokens=$null;$futureErrors=$null
  $futureAst=[Management.Automation.Language.Parser]::ParseInput($futureText,[ref]$futureTokens,[ref]$futureErrors)
  if($futureErrors.Count){foreach($e in $futureErrors){Write-Output ('PARSE '+$e.Extent.StartLineNumber+': '+$e.ErrorId+' '+$e.Message)};throw 'future installer syntax invalid'}
  $confirm=@($futureAst.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -ceq 'ConfirmLocalOperation'},$true))
  if($confirm.Count -ne 1){throw 'future warning helper count mismatch'}
  . ([ScriptBlock]::Create($confirm[0].Extent.Text))
  foreach($locale in @('zh','en')){
   $script:chosenLocale=$locale
   $warning=if($locale -ceq 'zh'){'可能中断正在执行的任务'}else{'Existing active tasks may be interrupted'}
   foreach($op in @('INSTALL','UPGRADE','RECOVER','REPAIR')){
    foreach($answer in @('y','n','')){
     $global:FixturePrompts=0;$global:FixtureAnswer=$answer;$global:FixtureEof=$false;$accepted=$false
     try{ConfirmLocalOperation $op;$accepted=$true}catch{}
     if($global:FixturePrompts -ne 1 -or $accepted -ne ($answer -ceq 'y') -or !$global:FixturePrompt.Contains('[y/N]') -or $global:FixturePrompt.Contains($warning) -ne ($op -cne 'INSTALL')){throw 'future explicit active-task warning confirmation mismatch'}
    }
   }
  }
  Assert $true 'actual generated future installer PowerShell syntax and single y/N: active-task interruption disclosed in upgrade/recover/repair, not fresh install'
 }finally{if(Test-Path -LiteralPath $future){Remove-Item -LiteralPath $future -Force}}
}
