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
    '-m','sentinel_bs_hub.main','serve','--host','127.0.0.1','--port','28780','--enable-local-inventory','--db',('"' + $db + '"')
) -RedirectStandardOutput (Join-Path $temp 'hub.out') -RedirectStandardError (Join-Path $temp 'hub.err') -PassThru
function Wait-Health {
    for ($i=0; $i -lt 60; $i++) {
        try { $null = Invoke-RestMethod "$base/healthz"; return } catch { Start-Sleep -Seconds 1 }
    }
    throw 'Test Hub did not become healthy'
}
function Wait-Online([string]$HostId, [string]$ReleaseId) {
    for ($i=0; $i -lt 60; $i++) {
        $response = Invoke-RestMethod "$base/api/hosts"
        $records = New-Object System.Collections.Generic.List[object]
        foreach ($hostRecord in $response) {
            if ($hostRecord.host_id -eq $HostId -and $hostRecord.status -eq 'online') {
                $records.Add($hostRecord)
            }
        }
        if ($records.Count -eq 1) {
            $telemetry = $records[0].telemetry
            if ($telemetry -and $telemetry.release_id -eq $ReleaseId -and
                $telemetry.os_name -eq 'Windows' -and $telemetry.memory_total_bytes -gt 0 -and
                $telemetry.storage_total_bytes -gt 0 -and $telemetry.cpu_count -gt 0) {
                $summary = $telemetry.config | ConvertTo-Json -Compress
                Write-Output "Hub config summary host=$HostId release=$ReleaseId $summary"
                if ($telemetry.config.policy_manager_compatible) { throw 'Windows must not claim signed policy support' }
                Write-Output "Hub telemetry and actual running release PASS: $ReleaseId"
                return
            }
        }
        Start-Sleep -Seconds 1
    }
    throw 'SCM agent did not authenticate or report expected release and native telemetry'
}
function Test-Agent([string]$HostId, [switch]$Admin) {
    $installed = Get-Content -LiteralPath (Join-Path $env:ProgramData 'SentinelBS\install-state.json') -Raw | ConvertFrom-Json
    Wait-Online $HostId $installed.active.id
    $smokeArgs = @((Join-Path $PSScriptRoot 'smoke_windows_agent.py'), $base, $HostId)
    if ($Admin) { $smokeArgs += 'admin' }
    & python @smokeArgs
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
    # Real SCM recovery test. This script is restricted to a disposable CI runner.
    $before = Get-CimInstance Win32_Service -Filter "Name='SentinelBS'"
    if ($before.State -ne 'Running' -or $before.ProcessId -le 0) { throw 'Missing running test service' }
    $failedPid = $before.ProcessId
    Stop-Process -Id $failedPid -Force
    $recovered = $false
    for ($i=0; $i -lt 75; $i++) {
        $after = Get-CimInstance Win32_Service -Filter "Name='SentinelBS'"
        if ($after.State -eq 'Running' -and $after.ProcessId -gt 0 -and $after.ProcessId -ne $failedPid) {
            $recovered = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $recovered) { throw 'SCM did not automatically recover from a process crash' }
    Test-Agent $hostId
    if ((Get-FileHash -LiteralPath $identityPath).Hash -ne $identityHash) { throw 'Crash recovery changed identity' }
    Write-Output 'SCM crash recovery, reconnected identity and live jobs: PASS'
    # A distinct test-only release ID exercises switching without building a second real release.
    $fixture = Join-Path $temp 'upgrade.zip'
    & python -c "import zipfile,json,sys; a=zipfile.ZipFile(sys.argv[1]); b=zipfile.ZipFile(sys.argv[2],'w',compression=zipfile.ZIP_DEFLATED); [(b.writestr(n,json.dumps(dict(json.loads(a.read(n)),release_id='f'*40))) if n=='release.json' else b.writestr(n,a.read(n))) for n in a.namelist()]; b.close(); a.close()" $Bundle $fixture
    if ($LASTEXITCODE -ne 0) { throw 'Upgrade fixture creation failed' }
    # A forged target ID must be rejected before any service/state change.
    $oldStateHash = (Get-FileHash -LiteralPath $statePath).Hash
    $oldProcess = (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'").ProcessId
    $rejected = $false
    try {
        & $installer -Action Upgrade -ExpectedReleaseId ('e'*40) -Bundle $fixture -SHA256 (Get-FileHash -LiteralPath $fixture).Hash
    } catch {
        if ($_.Exception.Message -notmatch 'Unexpected target release ID') { throw }
        $rejected = $true
    }
    if (-not $rejected -or (Get-FileHash -LiteralPath $statePath).Hash -ne $oldStateHash -or
        (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'").ProcessId -ne $oldProcess -or
        (Test-Path -LiteralPath (Join-Path $env:ProgramFiles ('SentinelBS\releases\' + ('f'*40))))) {
        throw 'Rejected release changed managed state'
    }
    & $installer -Action Upgrade -Admin -Bundle $fixture -SHA256 (Get-FileHash -LiteralPath $fixture).Hash
    $upgraded = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $service = Get-CimInstance Win32_Service -Filter "Name='SentinelBS'"
    if ($upgraded.active.id -ne ('f'*40) -or $upgraded.previous.id -ne $initial.active.id -or
        -not $upgraded.admin -or $upgraded.account -ne 'LocalSystem' -or $service.StartName -ne 'LocalSystem') {
        throw 'Admin upgrade state or SCM identity mismatch'
    }
    Test-Agent $hostId -Admin
    & $installer -Action Rollback
    $rolled = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $service = Get-CimInstance Win32_Service -Filter "Name='SentinelBS'"
    if ($rolled.active.id -ne $initial.active.id -or (Get-FileHash -LiteralPath $identityPath).Hash -ne $identityHash -or
        -not $rolled.admin -or $rolled.account -ne 'LocalSystem' -or $service.StartName -ne 'LocalSystem') {
        throw 'Rollback did not preserve release, identity or Admin mode'
    }
    Test-Agent $hostId -Admin
    # A retry after rollback can re-use the exact verified installed bundle.
    # Do not promote or otherwise alter the existing account/configuration.
    $configPath = Join-Path $env:ProgramData 'SentinelBS\config.yaml'
    $configHash = (Get-FileHash -LiteralPath $configPath).Hash
    & $installer -Action Upgrade -ExpectedReleaseId ('f'*40) -Bundle $fixture -SHA256 (Get-FileHash -LiteralPath $fixture).Hash
    $retried = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    if ($retried.active.id -ne ('f'*40) -or $retried.account -ne 'LocalSystem' -or
        (Get-FileHash -LiteralPath $configPath).Hash -ne $configHash -or
        (Get-FileHash -LiteralPath $identityPath).Hash -ne $identityHash) {
        throw 'Exact release retry changed configuration or identity'
    }
    Test-Agent $hostId -Admin
    Write-Output 'Windows target binding and exact release retry: PASS'
    & $installer -Action Uninstall
    if (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'") { throw 'Uninstall did not remove SCM registration' }
    if ((Get-FileHash -LiteralPath $identityPath).Hash -ne $identityHash) { throw 'Uninstall changed identity' }

    # Disposable runner only: remove retained state and prove a fresh owner Admin install.
    Remove-Item -LiteralPath (Join-Path $env:ProgramFiles 'SentinelBS') -Recurse -Force
    Remove-Item -LiteralPath (Join-Path $env:ProgramData 'SentinelBS') -Recurse -Force
    & python (Join-Path $PSScriptRoot 'smoke_windows_enrollment.py') $db $installer $Bundle $base admin
    if ($LASTEXITCODE -ne 0) { throw 'Fresh Admin enrollment/install failed' }
    $adminState = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $adminHostId = (Get-Content -LiteralPath $identityPath -Raw | ConvertFrom-Json).host_id
    $service = Get-CimInstance Win32_Service -Filter "Name='SentinelBS'"
    Write-Output ("Fresh Admin SCM StartName=" + $service.StartName + " PathName=" + $service.PathName)
    if (-not $adminState.admin -or $adminState.account -ne 'LocalSystem' -or $service.StartName -ne 'LocalSystem') {
        throw 'Fresh Admin install did not use LocalSystem'
    }
    Test-Agent $adminHostId -Admin
    & $installer -Action Uninstall
    if (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'") { throw 'Admin uninstall did not remove SCM registration' }
    # Disposable Standard enrollment; exercise a profile change without changing release.
    Remove-Item -LiteralPath (Join-Path $env:ProgramFiles 'SentinelBS') -Recurse -Force
    Remove-Item -LiteralPath (Join-Path $env:ProgramData 'SentinelBS') -Recurse -Force
    & python (Join-Path $PSScriptRoot 'smoke_windows_enrollment.py') $db $installer $Bundle $base
    if ($LASTEXITCODE -ne 0) { throw 'Same-release migration fixture enrollment failed' }
    $sameBefore = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $sameHost = (Get-Content -LiteralPath $identityPath -Raw | ConvertFrom-Json).host_id
    $sameIdentityHash = (Get-FileHash -LiteralPath $identityPath).Hash
    $sameStateHash = (Get-FileHash -LiteralPath $statePath).Hash
    $sameBundleHash = (Get-FileHash -LiteralPath $Bundle).Hash
    Test-Agent $sameHost
    $duplicateRejected = $false
    try {
        & $installer -Action Upgrade -Bundle $Bundle -SHA256 $sameBundleHash
    } catch {
        if ($_.Exception.Message -notmatch 'Release already installed') { throw }
        $duplicateRejected = $true
    }
    if (-not $duplicateRejected -or (Get-FileHash -LiteralPath $statePath).Hash -ne $sameStateHash) {
        throw 'Ordinary duplicate upgrade was not rejected safely'
    }
    & $installer -Action Upgrade -Admin -Bundle $Bundle -SHA256 $sameBundleHash
    $sameAfter = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $service = Get-CimInstance Win32_Service -Filter "Name='SentinelBS'"
    if ($sameAfter.active.id -ne $sameBefore.active.id -or
        $sameAfter.active.manifest -ne $sameBefore.active.manifest -or
        $null -ne $sameAfter.previous -or
        -not $sameAfter.admin -or $sameAfter.account -ne 'LocalSystem' -or
        $service.StartName -ne 'LocalSystem' -or
        (Get-FileHash -LiteralPath $identityPath).Hash -ne $sameIdentityHash) {
        throw 'Same-release Admin migration changed release history or identity'
    }
    Test-Agent $sameHost -Admin
    Write-Output 'Same-release local Admin migration and duplicate rejection: PASS'
    & $installer -Action Uninstall
    if (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'") { throw 'Same-release migration uninstall failed' }
    # Monitoring must never run as LocalSystem or advertise mutating capabilities.
    Remove-Item -LiteralPath (Join-Path $env:ProgramFiles 'SentinelBS') -Recurse -Force
    Remove-Item -LiteralPath (Join-Path $env:ProgramData 'SentinelBS') -Recurse -Force
    & python (Join-Path $PSScriptRoot 'smoke_windows_enrollment.py') $db $installer $Bundle $base monitoring
    if ($LASTEXITCODE -ne 0) { throw 'Monitoring enrollment/install failed' }
    $monitorState = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $monitorHostId = (Get-Content -LiteralPath $identityPath -Raw | ConvertFrom-Json).host_id
    $service = Get-CimInstance Win32_Service -Filter "Name='SentinelBS'"
    if ($monitorState.admin -or $service.StartName -ne 'NT SERVICE\SentinelBS') {
        throw 'Monitoring install used an incorrect service account'
    }
    Wait-Online $monitorHostId $monitorState.active.id
    $monitorRecord = (Invoke-RestMethod "$base/api/hosts") | Where-Object { $_.host_id -eq $monitorHostId }
    $summary = $monitorRecord.telemetry.config
    if ($summary.allowed_command_count -ne 3 -or $summary.allowed_path_count -ne 0 -or $summary.allowed_service_count -ne 0) {
        throw 'Monitoring advertised incorrect configuration scope'
    }
    & $installer -Action Uninstall
    if (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'") { throw 'Monitoring uninstall failed' }
    'Monitoring, Standard, Admin upgrade, rollback, fresh Admin install and uninstall: PASS'
} finally {
    if (Get-CimInstance Win32_Service -Filter "Name='SentinelBS'") {
        try { & $installer -Action Uninstall } catch { Write-Warning 'Smoke cleanup failed; disposable runner only' }
    }
    if (-not $hub.HasExited) { Stop-Process -Id $hub.Id }
}
