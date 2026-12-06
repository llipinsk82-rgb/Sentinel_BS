# Copy a stable, ordinary directory tree to a NEW directory with whole-job byte telemetry.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Source,
    [Parameter(Mandatory=$true)][string]$Destination
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Assert-OrdinaryPath([string]$Path) {
    $current = $Path
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Reparse point is not supported: $current"
            }
        }
        $parent = [IO.Path]::GetDirectoryName($current.TrimEnd('\'))
        if (-not $parent -or $parent -eq $current) { break }
        $current = $parent
    }
}
$src = (Get-Item -LiteralPath $Source -Force).FullName.TrimEnd('\')
$dst = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
if (-not [IO.Directory]::Exists($src) -or $src -match '^[A-Za-z]:$' -or $dst -match '^[A-Za-z]:$') {
    throw 'Source must be an ordinary non-root directory; destination cannot be a volume root.'
}
if ($src -notmatch '^[A-Za-z]:\\' -or $dst -notmatch '^[A-Za-z]:\\') {
    throw 'Only local drive paths are supported.'
}
if ($dst.Equals($src,[StringComparison]::OrdinalIgnoreCase) -or
    $dst.StartsWith($src+'\',[StringComparison]::OrdinalIgnoreCase) -or
    $src.StartsWith($dst+'\',[StringComparison]::OrdinalIgnoreCase)) {
    throw 'Source and destination must not overlap.'
}
if (Test-Path -LiteralPath $dst) { throw 'Destination must not already exist.' }
if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($dst))) {
    throw 'Destination parent must exist.'
}
Assert-OrdinaryPath $src
Assert-OrdinaryPath $dst
$files = New-Object 'System.Collections.Generic.List[object]'
$dirs = New-Object 'System.Collections.Generic.List[string]'
$pending = New-Object 'System.Collections.Generic.Stack[string]'
$pending.Push($src)
[long]$total = 0
while ($pending.Count -gt 0) {
    $dir = $pending.Pop()
    foreach ($item in (Get-ChildItem -LiteralPath $dir -Force)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Reparse point is not supported: $($item.FullName)"
        }
        $relative = $item.FullName.Substring($src.Length + 1)
        if ($item.PSIsContainer) {
            $dirs.Add($relative)
            $pending.Push($item.FullName)
        } else {
            $files.Add([pscustomobject]@{Path=$item.FullName; Relative=$relative; Length=[long]$item.Length; Modified=$item.LastWriteTimeUtc})
            $total += [long]$item.Length
        }
    }
}
[long]$done = 0
function Emit-Progress([string]$Stage) {
    if ($Stage.Length -gt 128) { $Stage = $Stage.Substring(0,128) }
    $p = @{stage=$Stage; bytes_done=$done; bytes_total=$total}
    if ($total -eq 0 -and $Stage -eq 'completed') { $p.percent = 100 }
    if ($Stage -eq 'completed') { $p.eta_seconds = 0 }
    Write-Output ('@@SENTINEL_PROGRESS ' + ($p | ConvertTo-Json -Compress))
}
Emit-Progress 'copy:planned'
# No overwrite, deletion, mirror or source mutation; partial output is retained on error.
New-Item -ItemType Directory -Path $dst -ErrorAction Stop | Out-Null
foreach ($dir in $dirs) {
    [IO.Directory]::CreateDirectory([IO.Path]::Combine($dst,$dir)) | Out-Null
}
$buffer = New-Object byte[] (4MB)
$clock = [Diagnostics.Stopwatch]::StartNew()
$lastEmit = $clock.ElapsedMilliseconds
foreach ($entry in $files) {
    $target = [IO.Path]::Combine($dst,$entry.Relative)
    Assert-OrdinaryPath $entry.Path
    Assert-OrdinaryPath ([IO.Path]::GetDirectoryName($target))
    $inputStream = [IO.File]::Open($entry.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($inputStream.Length -ne $entry.Length -or [IO.File]::GetLastWriteTimeUtc($entry.Path) -ne $entry.Modified) {
            throw "Source changed after planning: $($entry.Path)"
        }
        $outputStream = [IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            [long]$fileDone = 0
            while (($n = $inputStream.Read($buffer,0,$buffer.Length)) -gt 0) {
                if ($fileDone + $n -gt $entry.Length) { throw 'Source grew during copy.' }
                $outputStream.Write($buffer,0,$n)
                $fileDone += $n
                $done += $n
                if ($clock.ElapsedMilliseconds - $lastEmit -ge 500 -and $done -lt $total) {
                    Emit-Progress ('copy:' + $entry.Relative)
                    $lastEmit = $clock.ElapsedMilliseconds
                }
            }
            if ($fileDone -ne $entry.Length) { throw 'Source length changed during copy.' }
            $outputStream.Flush($true)
        } finally { $outputStream.Dispose() }
    } finally { $inputStream.Dispose() }
    [IO.File]::SetLastWriteTimeUtc($target,$entry.Modified)
}
if ($done -ne $total) { throw 'Byte accounting mismatch.' }
Emit-Progress 'completed'
Write-Output ("Copied {0} files, {1} bytes." -f $files.Count,$done)
