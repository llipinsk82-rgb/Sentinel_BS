#Requires -Version 5.1
#Requires -RunAsAdministrator
param([Parameter(Mandatory=$true)][string]$Bundle)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $env:GITHUB_ACTIONS -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Lifecycle smoke is restricted to a disposable GitHub-hosted runner'
}
$installer = Join-Path $PSScriptRoot 'install_windows.ps1'
$base = 'http://127.0.0.1:28780'
$temp = Join-Path $env:RUNNER_TEMP 'sentinel-bs-scm-smoke'
New-Item -ItemType Directory -Path $temp | Out-Null
$db = Join-Path $temp 'hub.db'
$hub = Start-Process -FilePath (Get-Command python).Source -ArgumentList @(
    '-m','sentinel_bs_hub.main','serve','--host','127.0.0.1','--port','28780','--db',('"' + $db + '"')
) -RedirectStandardOutput (Join-Path $temp 'hub.out') -RedirectStandardError (Join-Path $temp 'hub.err') -PassThru
function Wait-Health {
    for ($i=0; $i -lt 60; $i++) {
        try { $null = Invoke-RestMethod "$base/healthz"; return } catch { Start-Sleep -Seconds 1 }
    }
    throw 'Test Hub did not become healthy'
}
function Wait-Online([string]$HostId, [string]$ReleaseId) {
    for ($i=0; $i -lt 60; $i++) {
        $hosts = @(Invoke-RestMethod "$base/api/hosts")
        $records = @($hosts | Where-Object { $_.host_id -eq $HostId -and $_.status -eq 'online' })
        if ($records.Count -eq 1) {
            $telemetry = $records[0].telemetry
            if ($telemetry -and $telemetry.release_id -eq $ReleaseId -and
                $telemetry.os_name -eq 'Windows' -and $telemetry.memory_total_bytes -gt 0 -and
                $telemetry.storage_total_bytes -gt 0 -and $telemetry.cpu_count -gt 0) {
                if ($telemetry.config.policy_manager_compatible) { throw 'Windows must not claim signed policy support' }
                Write-Output "Hub telemetry and actual running release PASS: $ReleaseId"
                return
            }
        }
        Start-Sleep -Seconds 1
    }
    throw 'SCM agent did not authenticate or report expected release and native telemetry'
}
function Test-Agent([string]$HostId) {
    $installed = Get-Content -LiteralPath (Join-Path $env:ProgramData 'SentinelBS\install-state.json') -Raw | ConvertFrom-Json
    Wait-Online $HostId $installed.active.id
    & python (Join-Path $PSScriptRoot 'smoke_windows_agent.py') $base $HostId
    if ($LASTEXITCODE -ne 0) { throw 'SCM agent operation smoke failed' }
}
try {
    Wait-Health
    & python (Join-Path $PSScriptRoot 'smoke_windows_enrollment.py') $db $installer $Bundle $base
    if ($LASTEXITCODE -ne 0) { throw 'Fixture enrollment/install failed' }
    $statePath = Join-Path $env:ProgramData 'SentinelBS\install-state.json'
    $identityPath = Join-Path $env:ProgramData 'SentinelBS\identity.json'
    $initial = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $hostId = (Get-Content -LiteralPath $identityPath -Raw | ConvertFrom-Json).host_id
    $identityHash = (Get-FileHash -LiteralPath $identityPath).Hash
    $service = Get-CimInstance Win32_Service -Filter "Name='SentinelBS'"
    if ($service.StartMode -ne 'Auto' -or $service.StartName -ne 'NT SERVICE\SentinelBS') { throw 'Wrong SCM startup or account' }
    Test-Agent $hostId
    # A distinct test-only release ID exercises switching without building a second real release.
    $fixture = Join-Path $temp 'upgrade.zip'
    & python -c "import zipfile,json,sys; a=zipfile.ZipFile(sys.argv[1]); b=zipfile.ZipFile(sys.argv[2],'w',compression=zipfile.ZIP_DEFLATED); [(b.writestr(n,json.dumps(dict(json.loads(a.read(n)),release_id='f'*40))) if n=='release.json' else b.writestr(n,a.read(n))) for n in a.namelist()]; b.close(); a.close()" $Bundle $fixture
    if ($LASTEXITCODE -ne 0) { throw 'Upgrade fixture creation failed' }
    & $installer -Action Upgrade -Bundle $fixture -SHA256 (Get-FileHash -LiteralPath $fixture).Hash
    $upgraded = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    if ($upgraded.active.id -ne ('f'*40) -or $upgraded.previous.id -ne $initial.active.id) { throw 'Upgrade state mismatch' }
    Test-Agent $hostId
    & $installer -Action Rollback
    $rolled = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    if ($rolled.active.id -ne $initial.active.id -or (Get-FileHash -LiteralPath $identityPath).Hash -ne $identityHash) { throw 'Rollback did not preserve release or identity' }
    Test-Agent $hostId
    & $installer -Action Uninstall
    if (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'") { throw 'Uninstall did not remove SCM registration' }
    if ((Get-FileHash -LiteralPath $identityPath).Hash -ne $identityHash) { throw 'Uninstall changed identity' }
    'Install, automatic startup, upgrade, rollback and uninstall: PASS'
} finally {
    if (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'") {
        try { & $installer -Action Uninstall } catch { Write-Warning 'Smoke cleanup failed; disposable runner only' }
    }
    if (-not $hub.HasExited) { Stop-Process -Id $hub.Id }
}
