# Isolated parser-only fixture. Input is never evaluated or invoked.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Microsoft.PowerShell.Core\Import-Module Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference = 'None'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$reader = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), $utf8)
$writer = [System.IO.StreamWriter]::new([Console]::OpenStandardOutput(), $utf8)
$writer.AutoFlush = $true
# Fixed default alias lookup only; the request never chooses a name to resolve.
$fixedAlias = Microsoft.PowerShell.Utility\Get-Alias -Name saps -ErrorAction SilentlyContinue
$fixedAliasTarget = if ($null -ne $fixedAlias) { $fixedAlias.Definition } else { $null }
# Read bounded lines of test cases from our Rust parent. Exits cleanly on EOF
# (supporting both single-shot probes and persistent line-by-line reuse).
while ($null -ne ($line = $reader.ReadLine())) {
    if ($line.Length -gt 32768) { throw 'invalid probe batch' }
    $request = Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $line
    if ($request.inputs.Count -lt 1 -or $request.inputs.Count -gt 32) { throw 'invalid probe count' }
    foreach ($source in $request.inputs) {
        if ($source -isnot [string] -or $source.Length -gt 32768) { throw 'invalid probe source' }
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
        $nodes = @($ast.FindAll({ param($node) $true }, $true))
        if ($nodes.Count -gt 256) { throw 'AST exceeds probe bound' }
        $names = @($nodes | ForEach-Object { $_.GetType().Name })
        $commands = @($nodes | Where-Object { $_ -is [System.Management.Automation.Language.CommandAst] } | ForEach-Object {
            $command = $_
            $name = $command.GetCommandName()
            $meaning = $name
            # Actual frozen helper resolves literal aliases/applications with
            # Get-Command and autoload off. This synthetic probe refuses UNC.
            if ($null -ne $name -and -not $name.StartsWith('\\')) {
                $found = @(Microsoft.PowerShell.Core\Get-Command -Name ([System.Management.Automation.WildcardPattern]::Escape($name)) -ErrorAction SilentlyContinue)
                if ($found.Count -gt 0) {
                    if ($found[0].CommandType -eq 'Alias') { $meaning = $found[0].Definition }
                    else { $meaning = $found[0].Name }
                }
            }
            [ordered]@{
                name = $name
                meaning = $meaning
                invocation = [string]$command.InvocationOperator
                kinds = @($command.CommandElements | ForEach-Object { $_.GetType().Name })
                values = @($command.CommandElements | ForEach-Object {
                    $element = $_
                    $value = $null
                    if ($element -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $value = $element.Value }
                    elseif ($element -is [System.Management.Automation.Language.CommandParameterAst]) { $value = $element.Extent.Text }
                    [ordered]@{kind=$element.GetType().Name;value=$value;written=$element.Extent.Text}
                })
                start = $command.Extent.StartOffset
                end = $command.Extent.EndOffset
            }
        })
        $result = [ordered]@{
            errors = @($errors).Count
            unsupported_variable = @($nodes | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and ($_.Splatted -or $_.VariablePath.UserPath -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') }).Count -gt 0
            default_saps_target = $fixedAliasTarget
            ast_types = $names
            commands = $commands
        }
        $writer.WriteLine((Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $result -Depth 8 -Compress))
    }
    $writer.Flush()
}
