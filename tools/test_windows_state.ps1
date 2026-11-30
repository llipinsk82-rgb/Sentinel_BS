# Exercise only the installer state functions in an isolated temporary directory.
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'install_windows.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Parse failed'}
foreach($name in @('Assert-NotReparse','Save-State')){
    $fn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if(-not $fn){throw "Missing $name"}
    . ([ScriptBlock]::Create($fn.Extent.Text))
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('sb-state-test-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $StatePath=Join-Path $dir 'install-state.json'
    Save-State ([pscustomobject]@{active='first';previous=$null})
    Save-State ([pscustomobject]@{active='second';previous='first'})
    $current=Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    if($current.active -ne 'second' -or $current.previous -ne 'first'){throw 'State mismatch'}
    $backups=@(Get-ChildItem -LiteralPath $dir -Filter '*.bak')
    if($backups.Count -ne 1){throw 'Backup mismatch'}
    if((Get-Content -LiteralPath $backups[0].FullName -Raw | ConvertFrom-Json).active -ne 'first'){throw 'Backup content mismatch'}
    if(@(Get-ChildItem -LiteralPath $dir -Filter '*.new').Count){throw 'Temporary file leaked'}
    'Atomic state update + previous version backup PASS'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
