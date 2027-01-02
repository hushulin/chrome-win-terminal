using namespace System.Management.Automation.Language
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$source = [Console]::In.ReadToEnd()
# Only short synthetic queries. Reject directives before calling the parser.
if ($source.Length -gt 512 -or $source -match '[#;\p{Cc}]|\busing\b') { exit 1 }
$tokens = $errors = $null
$root = [Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
if ($errors.Count -or $root.EndBlock.Statements.Count -ne 1) { exit 1 }
$pipeline = $root.EndBlock.Statements[0]
if ($pipeline -isnot [PipelineAst] -or $pipeline.Background -or
    $pipeline.Extent.Text -cne $source) { exit 1 }
$stages = @()
foreach ($cmd in $pipeline.PipelineElements) {
    if ($cmd -isnot [CommandAst] -or $cmd.Redirections.Count -or
        $cmd.InvocationOperator -ne [TokenKind]::Unknown -or !$cmd.GetCommandName()) { exit 1 }
    $atoms = @()
    foreach ($node in $cmd.CommandElements) {
        $text = $node.Extent.Text
        if (!$atoms.Count) {
            if ($node -isnot [StringConstantExpressionAst] -or
                $node.StringConstantType -ne 'BareWord' -or $text -cne $cmd.GetCommandName()) { exit 1 }
            $atoms += @{name=$text}
        } elseif ($node -is [CommandParameterAst] -and $null -eq $node.Argument) {
            $atoms += @{parameter=$text}
        } elseif ($node -is [StringConstantExpressionAst] -and
                  $node.StringConstantType -in 'SingleQuoted','DoubleQuoted') {
            $atoms += @{literal=$text}
        } elseif ($node -is [ConstantExpressionAst] -and $node.Value -is [int]) {
            $atoms += @{integer=$text}
        } else { exit 1 }
    }
    $stages += ,$atoms
}
[Console]::Write((ConvertTo-Json -InputObject $stages -Depth 5 -Compress))
