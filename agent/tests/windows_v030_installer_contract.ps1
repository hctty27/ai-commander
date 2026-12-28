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
  foreach($answer in @('u','y','U','Y','n','N','','UPGRADE','yes',' y ')){
   $global:FixturePrompts=0;$global:FixtureAnswer=$answer;$global:FixtureEof=$false
   $accepted=$false
   try{ConfirmLocalOperation $op;$accepted=$true}catch{}
   if($global:FixturePrompts -ne 1 -or $accepted -ne ($answer -cin @('y','Y','u','U')) -or $script:allowWebUpdates -ne ($answer -cin @('u','U')) -or !$global:FixturePrompt.Contains('[y/u/N]')){throw 'one exact y/u/N prompt contract mismatch'}
   if($locale -ceq 'zh' -and !$global:FixturePrompt.Contains('继续')){throw 'missing localized local prompt'}
  }
  $global:FixturePrompts=0;$global:FixtureEof=$true;$accepted=$false
  try{ConfirmLocalOperation $op;$accepted=$true}catch{}
  if($accepted -or $global:FixturePrompts -ne 1){throw 'EOF confirmation did not cancel'}
 }
}
Assert $true 'actual exact local helper one prompt, u/U only opts in for every mode and both languages; lowercase/uppercase N, empty, EOF, long word and arbitrary input cancel'
$invocations=@($ast.FindAll({param($x) $x -is [Management.Automation.Language.CommandAst] -and $x.GetCommandName() -ceq 'ConfirmLocalOperation'},$true))
Assert ($invocations.Count -eq 1) 'actual canonical script contains one explicit local operation confirmation'
$approval=$raw.IndexOf('ConfirmLocalOperation $operation')
$download=$raw.IndexOf('$stage=DownloadPackage',$approval)
$stop=$raw.IndexOf('if($existing){StopApprovedTrayAfterConsent}',$approval)
Assert ($approval -gt 0 -and $download -gt $approval -and $stop -gt $download) 'actual canonical update stages package then requests graceful stop only after local confirmation'
Assert (!$raw.Contains('Stop-Process') -and !$raw.Contains('TerminateProcess') -and !$raw.Contains('.Stop(')) 'no forced task/process termination in candidate setup'
