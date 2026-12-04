#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('Install','Upgrade','Rollback','Uninstall')]
    [string]$Action,
    [string]$Bundle,
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$SHA256,
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$ExpectedReleaseId,
    [switch]$RequireReconnect,
    [ValidateRange(5,180)]
    [int]$ReconnectTimeoutSeconds = 120,
    [string]$HubUrl,
    [string]$Config,
    [switch]$Admin,
    [switch]$Monitoring,
    [switch]$EnrollmentFromStdin,
    [switch]$AllowLoopbackHttp
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($Monitoring -and ($Admin -or $Config -or $Action -ne 'Install')) { throw 'Monitoring is an install-only preset and cannot be combined with Admin or Config' }
if ($ExpectedReleaseId -and ($Action -ne 'Upgrade' -or $Admin -or $Config)) {
    throw 'ExpectedReleaseId is for account-preserving upgrades only'
}
if ($RequireReconnect -and -not $ExpectedReleaseId) {
    throw 'RequireReconnect needs an exact account-preserving upgrade target'
}
$Name = 'SentinelBS'
$VirtualAccount = "NT SERVICE\$Name"
$Account = $(if ($Admin) { 'LocalSystem' } else { $VirtualAccount })
$App = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $Name
$Data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $Name
$Releases = Join-Path $App 'releases'
$StatePath = Join-Path $Data 'install-state.json'
$Identity = Join-Path $Data 'identity.json'
$ConfigPath = Join-Path $Data 'config.yaml'
$LogPath = Join-Path $Data 'logs\agent.log'
$SystemSid = 'S-1-5-18'
$AdminSid = 'S-1-5-32-544'

function Assert-NotReparse([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Reparse point refused: $Path"
    }
}

function Set-PrivateAcl([string]$Path, [string]$ServiceSid = '', [string]$ServiceRights = 'ReadAndExecute') {
    $item = Get-Item -LiteralPath $Path -Force
    Assert-NotReparse $Path
    $inherit = [Security.AccessControl.InheritanceFlags]::None
    if ($item.PSIsContainer) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    } else {
        $acl = New-Object Security.AccessControl.FileSecurity
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($AdminSid))
    $aclSids = @($SystemSid, $AdminSid, $ServiceSid) | Where-Object { $_ } | Select-Object -Unique
    foreach ($sid in $aclSids) {
        $rights = if ($sid -in @($SystemSid, $AdminSid)) {
            'FullControl'
        } elseif ($sid -eq $ServiceSid) {
            $ServiceRights
        } else {
            throw "Unexpected ACL trustee: $sid"
        }
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            [Security.AccessControl.FileSystemRights]$rights, $inherit,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Assert-PrivateRoot([string]$Path, [string]$ServiceSid) {
    Assert-NotReparse $Path
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (-not $acl.AreAccessRulesProtected -or $owner -notin @($SystemSid, $AdminSid)) {
        throw "Unexpected root owner or inheritance: $Path"
    }
    $seen = @{}
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        if ($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $seen.ContainsKey($sid)) {
            throw "Unexpected root ACL: $Path"
        }
        $expected = if ($sid -in @($SystemSid, $AdminSid)) {
            [Security.AccessControl.FileSystemRights]::FullControl
        } elseif ($sid -eq $ServiceSid) {
            [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize
        } else { throw "Unexpected root trustee: $Path" }
        if ($rule.FileSystemRights -ne $expected) { throw "Unexpected root rights: $Path" }
        $seen[$sid] = $true
    }
    foreach ($sid in (@($SystemSid, $AdminSid, $ServiceSid) | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not $seen.ContainsKey($sid)) { throw "Missing root trustee: $Path" }
    }
}

function New-NativeService([string]$Command) {
    # Virtual accounts require a NULL password, not an empty string.
    if (-not ('SentinelBS.NativeInstaller' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace SentinelBS {
    public static class NativeInstaller {
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern IntPtr OpenSCManagerW(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern IntPtr CreateServiceW(IntPtr manager, string name, string display,
            uint access, uint type, uint start, uint error, string command, string group,
            IntPtr tag, string dependencies, string account, string password);
        [DllImport("advapi32.dll", SetLastError=true)]
        private static extern bool CloseServiceHandle(IntPtr handle);
        public static void Create(string name, string command, string account) {
            IntPtr manager = OpenSCManagerW(null, null, 0x0002);
            if (manager == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                string startName = String.Equals(account, "LocalSystem", StringComparison.OrdinalIgnoreCase) ? null : account;
                IntPtr service = CreateServiceW(manager, name, "Sentinel_BS Agent", 0x0004,
                    0x10, 3, 1, command, null, IntPtr.Zero, null, startName, null);
                if (service == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                CloseServiceHandle(service);
            } finally { CloseServiceHandle(manager); }
        }
    }
}
'@
    }
    [SentinelBS.NativeInstaller]::Create($Name, $Command, $Account)
}
function Get-ServiceRecord {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
}
function Invoke-ServiceMethod($Service, [string]$Method, [hashtable]$Arguments = @{}) {
    $result = Invoke-CimMethod -InputObject $Service -MethodName $Method -Arguments $Arguments
    if ($result.ReturnValue -ne 0) { throw "SCM $Method failed: $($result.ReturnValue)" }
}
function Wait-ServiceState([string]$Status) {
    $service = Get-Service -Name $Name
    $service.WaitForStatus([ServiceProcess.ServiceControllerStatus]$Status, [TimeSpan]::FromSeconds(30))
    $service.Refresh()
    if ($service.Status -ne $Status) { throw "Service did not reach $Status" }
}
function Stop-Agent {
    if ((Get-Service -Name $Name).Status -ne 'Stopped') {
        Stop-Service -Name $Name
        Wait-ServiceState 'Stopped'
    }
}
function Start-Agent {
    Start-Service -Name $Name
    Wait-ServiceState 'Running'
}
function Set-AgentRecovery {
    # Only the managed SentinelBS service. No reboot or external recovery command.
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    & $sc failure $Name 'reset=' '86400' 'actions=' 'restart/5000/restart/15000/restart/60000'
    if ($LASTEXITCODE -ne 0) { throw 'SCM recovery configuration failed' }
    & $sc failureflag $Name 1
    if ($LASTEXITCODE -ne 0) { throw 'SCM non-crash recovery configuration failed' }
}

function New-ReconnectGuard([string]$Target) {
    if ($Target -cne $ExpectedReleaseId -or $Account -ne 'LocalSystem') {
        throw 'Reconnect guard requires existing LocalSystem administration'
    }
    $path = Join-Path $Data '.ota-reconnect.json'
    $nonce = [Guid]::NewGuid().ToString('N')
    $ack = Join-Path $Data ('.ota-reconnect-' + $nonce + '.ok')
    $bytes = [Text.Encoding]::UTF8.GetBytes((@{target=$Target; nonce=$nonce} | ConvertTo-Json -Compress))
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    try { Set-PrivateAcl $path }
    catch { Remove-Item -LiteralPath $path -Force; throw }
    [pscustomobject]@{path=$path; ack=$ack; nonce=$nonce; target=$Target}
}
function Wait-ReconnectGuard($Guard) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.Elapsed.TotalSeconds -lt $ReconnectTimeoutSeconds) {
        if (Test-Path -LiteralPath $Guard.ack -PathType Leaf) {
            Assert-NotReparse $Guard.ack
            $expected = $Guard.nonce + ':' + $Guard.target
            if ([IO.File]::ReadAllText($Guard.ack) -ceq $expected) {
                Write-Output 'Authenticated target reconnect confirmed'
                return
            }
            throw 'Invalid reconnect acknowledgement'
        }
        if ((Get-Service -Name $Name).Status -ne 'Running') { throw 'Target service stopped before reconnect' }
        Start-Sleep -Milliseconds 500
    }
    throw 'Target did not reconnect before deadline'
}
function Remove-ReconnectGuard($Guard) {
    if (-not $Guard) { return }
    if (Test-Path -LiteralPath $Guard.path -PathType Leaf) {
        Assert-NotReparse $Guard.path
        $record = Get-Content -LiteralPath $Guard.path -Raw | ConvertFrom-Json
        if ($record.nonce -cne $Guard.nonce -or $record.target -cne $Guard.target) {
            throw 'Reconnect guard changed; refusing cleanup'
        }
        Remove-Item -LiteralPath $Guard.path -Force
    }
    if (Test-Path -LiteralPath $Guard.ack -PathType Leaf) {
        Assert-NotReparse $Guard.ack
        Remove-Item -LiteralPath $Guard.ack -Force
    }
}

function Verify-Release([string]$Root, [string]$ExpectedManifest = '') {
    Assert-NotReparse $Root
    $manifestPath = Join-Path $Root 'release.json'
    Assert-NotReparse $manifestPath
    $manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
    if ($ExpectedManifest -and $manifestHash -ne $ExpectedManifest) {
        throw 'Installed manifest SHA256 mismatch'
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.platform -ne 'windows-x86_64' -or $manifest.release_id -notmatch '^[0-9a-f]{40}$') {
        throw 'Invalid Windows release manifest'
    }
    $expected = @{}
    foreach ($entry in $manifest.files) {
        if ($entry.path -notmatch '^[^\\:/]+(?:/[^\\:/]+)*$' -or
            ($entry.path.Split('/') | Where-Object { $_ -in @('.','..') }) -or
            $entry.sha256 -notmatch '^[0-9a-f]{64}$' -or
            $expected.ContainsKey($entry.path) -or $entry.path -eq 'release.json') {
            throw 'Invalid manifest entry'
        }
        $expected[$entry.path] = $entry.sha256
    }
    foreach ($item in Get-ChildItem -LiteralPath $Root -Recurse -Force) {
        Assert-NotReparse $item.FullName
        if ($item.PSIsContainer) { continue }
        $relative = $item.FullName.Substring($Root.Length+1).Replace('\','/')
        if ($relative -eq 'release.json') { continue }
        if (-not $expected.ContainsKey($relative) -or
            (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ne $expected[$relative]) {
            throw "Release integrity failure: $relative"
        }
        $expected.Remove($relative)
    }
    if ($expected.Count -ne 0) { throw 'Release is missing manifest files' }
    if (-not (Test-Path -LiteralPath (Join-Path $Root 'runtime\python.exe') -PathType Leaf)) {
        throw 'Missing portable Python'
    }
    [pscustomobject]@{ id=$manifest.release_id; manifest=$manifestHash }
}
function Stage-Release {
    if (-not $Bundle -or -not $SHA256) { throw 'Bundle and trusted SHA256 required' }
    $source = (Resolve-Path -LiteralPath $Bundle).Path
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $SHA256) {
        throw 'Bundle SHA256 mismatch'
    }
    $stage = Join-Path $Releases ('.stage-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage | Out-Null
    try {
        Set-PrivateAcl $stage
        # Copy and re-check to close the gap between checking and extracting the input.
        $zip = Join-Path $stage 'bundle.zip'
        Copy-Item -LiteralPath $source -Destination $zip
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $SHA256) {
            throw 'Staged bundle SHA256 mismatch'
        }
        $expanded = Join-Path $stage 'expanded'
        Expand-Archive -LiteralPath $zip -DestinationPath $expanded
        $record = Verify-Release $expanded
        if ($ExpectedReleaseId -and $record.id -cne $ExpectedReleaseId) {
            throw 'Unexpected target release ID'
        }
        $target = Join-Path $Releases $record.id
        if (Test-Path -LiteralPath $target) {
            if (-not $ExpectedReleaseId -or $Action -ne 'Upgrade' -or $record.id -eq $state.active.id) {
                throw 'Release already installed; use Rollback where applicable'
            }
            # Retry a previously staged exact bundle, never overwrite another release.
            $existing = Verify-Release $target $record.manifest
            if ($existing.id -cne $record.id) { throw 'Existing target release mismatch' }
        } else {
            Move-Item -LiteralPath $expanded -Destination $target
        }
        $record
    } finally {
        # Only the newly created private temporary staging directory.
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
function Service-Command($Release, [string]$WsUrl) {
    if ($Release.id -notmatch '^[0-9a-f]{40}$' -or $WsUrl -match '["\s]') {
        throw 'Unsafe service arguments'
    }
    $python = Join-Path (Join-Path $Releases $Release.id) 'runtime\python.exe'
    foreach ($p in @($python, $Identity, $ConfigPath, $LogPath)) {
        if ($p -match '["\r\n]') { throw 'Unsafe service path' }
    }
    '"{0}" -I -B -m sentinel_bs_agent.windows.windows_service_host --service-name {1} --identity-path "{2}" --config-path "{3}" --hub-ws-url "{4}" --log-path "{5}"' -f $python,$Name,$Identity,$ConfigPath,$WsUrl,$LogPath
}
function Save-State($State) {
    $dir = Split-Path -Parent $StatePath
    $nonce = [Guid]::NewGuid().ToString('N')
    $tmp = Join-Path $dir ('.install-state-' + $nonce + '.new')
    $backup = Join-Path $dir ('install-state-' + $nonce + '.bak')
    try {
        $State | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $tmp -Encoding UTF8
        if (Test-Path -LiteralPath $StatePath) {
            Assert-NotReparse $StatePath
            # Windows PowerShell 5.1 converts $null in the string overload to
            # an empty path. Supply a real, unique backup in the protected root.
            [IO.File]::Replace($tmp, $StatePath, $backup)
        } else {
            Move-Item -LiteralPath $tmp -Destination $StatePath
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force
        }
    }
}
function Validate-Config($Release, [string]$Path = $ConfigPath) {
    $python = Join-Path (Join-Path $Releases $Release.id) 'runtime\python.exe'
    & $python -I -B -c 'from sentinel_bs_agent.windows.config import ConfigManager; import sys; ConfigManager(sys.argv[1]).load()' $Path
    if ($LASTEXITCODE -ne 0) { throw 'Agent configuration validation failed' }
}

if ($Action -eq 'Install') {
    if ((Get-ServiceRecord) -or (Test-Path -LiteralPath $App) -or (Test-Path -LiteralPath $Data)) {
        throw 'Existing service or installation directories; refusing to overwrite state'
    }
    $uri = [Uri]$HubUrl
    if (-not $uri.IsAbsoluteUri -or $uri.AbsolutePath -ne '/' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
        ($uri.Scheme -ne 'https' -and -not ($AllowLoopbackHttp -and $uri.IsLoopback -and $uri.Scheme -eq 'http'))) {
        throw 'Use an HTTPS hub base URL (loopback HTTP only for isolated tests)'
    }
    $http = $uri.GetLeftPart([UriPartial]::Authority)
    $ws = $(if ($uri.Scheme -eq 'https') { 'wss' } else { 'ws' }) + '://' + $uri.Authority + '/agent/ws'
    foreach ($root in @($App, $Data)) {
        New-Item -ItemType Directory -Path $root | Out-Null
        Set-PrivateAcl $root
    }
    New-Item -ItemType Directory -Path $Releases | Out-Null
    $release = Stage-Release
    $target = Join-Path $Releases $release.id
    $created = $false
    try {
        New-NativeService (Service-Command $release $ws)
        $created = $true
        $sid = $(if ($Account -eq 'LocalSystem') { $SystemSid } else { [Security.Principal.NTAccount]::new($Account).Translate([Security.Principal.SecurityIdentifier]).Value })
        Set-PrivateAcl $App $sid
        Set-PrivateAcl $target $sid
        Set-PrivateAcl $Data $sid
        foreach ($dir in @('logs','workspace')) {
            $path = Join-Path $Data $dir
            New-Item -ItemType Directory -Path $path | Out-Null
            Set-PrivateAcl $path $sid 'Modify'
        }
        if ($Config) {
            Copy-Item -LiteralPath $Config -Destination $ConfigPath
        } else {
            $configName = $(if ($Admin) { 'config-admin.yaml' } elseif ($Monitoring) { 'config-monitoring.yaml' } else { 'config.yaml' })
            $default = Get-Content -LiteralPath (Join-Path $target $configName) -Raw
            $default.Replace('C:\ProgramData\SentinelBS\workspace', (Join-Path $Data 'workspace')).Replace('C:\Windows\System32', (Join-Path $env:SystemRoot 'System32')) |
                Set-Content -LiteralPath $ConfigPath -Encoding UTF8
        }
        Set-PrivateAcl $ConfigPath $sid 'Read'
        Validate-Config $release
        $python = Join-Path $target 'runtime\python.exe'
        if ($EnrollmentFromStdin) {
            # Do not put enrollment input on argv or write it to disk.
            $inputLine = [Console]::ReadLine()
            if ([string]::IsNullOrWhiteSpace($inputLine)) { throw 'Missing enrollment input' }
            $info = New-Object System.Diagnostics.ProcessStartInfo
            $info.FileName = $python
            $info.Arguments = '-I -B -m sentinel_bs_agent.windows.main enroll --identity-path "' + $Identity + '" --hub-http-url "' + $http + '" --token-stdin'
            $info.UseShellExecute = $false
            $info.RedirectStandardInput = $true
            $child = [Diagnostics.Process]::Start($info)
            try {
                $child.StandardInput.WriteLine($inputLine)
                $child.StandardInput.Close()
                $inputLine = $null
                if (-not $child.WaitForExit(30000)) { $child.Kill(); throw 'Enrollment timed out' }
                if ($child.ExitCode -ne 0) { throw 'Enrollment failed' }
            } finally { $child.Dispose() }
        } else {
            & $python -I -B -m sentinel_bs_agent.windows.main enroll --identity-path $Identity --hub-http-url $http --token-prompt
            if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed' }
        }
        Set-PrivateAcl $Identity $sid 'FullControl'
        Set-AgentRecovery
        Start-Agent
        Set-Service -Name $Name -StartupType Automatic
        Save-State ([pscustomobject]@{ active=$release; previous=$null; ws=$ws; sid=$sid; account=$Account; admin=[bool]$Admin })
        Write-Output "Installed $($release.id); SCM running"
    } catch {
        if ($created) {
            try { Stop-Agent; Invoke-ServiceMethod (Get-ServiceRecord) 'Delete' } catch { Write-Warning 'Partial service cleanup failed; inspect SCM manually' }
        }
        Write-Warning 'Installation failed; new directories and enrollment state are preserved for diagnosis'
        throw
    }
    return
}

$service = Get-ServiceRecord
if (-not $service -or -not (Test-Path -LiteralPath $StatePath)) { throw 'Managed installation not found' }
Assert-NotReparse $Data
Assert-NotReparse $StatePath
$state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
$ExistingAccount = $(if ($state.PSObject.Properties.Name -contains 'account') { [string]$state.account } else { $VirtualAccount })
$ExistingSid = $(if ($ExistingAccount -eq 'LocalSystem') { $SystemSid } else { [Security.Principal.NTAccount]::new($ExistingAccount).Translate([Security.Principal.SecurityIdentifier]).Value })
$Account = $ExistingAccount
$sid = $ExistingSid
Assert-PrivateRoot $App $sid
Assert-PrivateRoot $Data $sid
Assert-NotReparse $Releases
if ($state.sid -ne $sid -or $service.StartName -ne $Account -or $service.PathName -ne (Service-Command $state.active $state.ws)) {
    throw 'SCM identity or command does not match managed state'
}

if ($Action -eq 'Uninstall') {
    Stop-Agent
    Invoke-ServiceMethod (Get-ServiceRecord) 'Delete'
    Write-Output 'Service removed; releases, configuration and identity retained'
    return
}

$promoteAdmin = ($Action -eq 'Upgrade' -and $Admin)
$configBackup = $null

if ($Action -eq 'Upgrade') {
    $next = Stage-Release
    Set-PrivateAcl (Join-Path $Releases $next.id) $sid
    if ($promoteAdmin) {
        $adminConfig = Join-Path (Join-Path $Releases $next.id) 'config-admin.yaml'
        if (-not (Test-Path -LiteralPath $adminConfig -PathType Leaf)) {
            throw 'Admin profile missing from Windows release'
        }
        $configBackup = Join-Path $Data ('.config-pre-admin-' + [Guid]::NewGuid().ToString('N') + '.yaml')
        Copy-Item -LiteralPath $ConfigPath -Destination $configBackup
        Set-PrivateAcl $configBackup
        Validate-Config $next $adminConfig
    }
} else {
    if (-not $state.previous) { throw 'No previous release to roll back to' }
    $next = $state.previous
}
if ($next.id -notmatch '^[0-9a-f]{40}$') { throw 'Invalid rollback release ID' }
$null = Verify-Release (Join-Path $Releases $next.id) $next.manifest
$null = Verify-Release (Join-Path $Releases $state.active.id) $state.active.manifest
if (-not $promoteAdmin) { Validate-Config $next }
$oldCommand = $service.PathName
$wasRunning = (Get-Service -Name $Name).Status -eq 'Running'
$reconnectGuard = $null
$reconnectCleanup = $false
if ($RequireReconnect) { $reconnectGuard = New-ReconnectGuard $next.id }
try {
    Stop-Agent
    if ($promoteAdmin) {
        Copy-Item -LiteralPath $adminConfig -Destination $ConfigPath -Force
        Set-PrivateAcl $ConfigPath $SystemSid 'Read'
    }
    if ($promoteAdmin -and $ExistingAccount -ne 'LocalSystem') {
        Invoke-ServiceMethod (Get-ServiceRecord) 'Change' @{
            PathName=(Service-Command $next $state.ws)
            StartName='LocalSystem'
            StartPassword=$null
        }
        $Account = 'LocalSystem'
        $sid = $SystemSid
    } else {
        Invoke-ServiceMethod (Get-ServiceRecord) 'Change' @{ PathName=(Service-Command $next $state.ws) }
        if ($promoteAdmin) {
            $Account = 'LocalSystem'
            $sid = $SystemSid
        }
    }
    if ($promoteAdmin) {
        Set-PrivateAcl $App $sid
        Set-PrivateAcl (Join-Path $Releases $next.id) $sid
        Set-PrivateAcl $Data $sid
        foreach ($dir in @('logs','workspace')) {
            Set-PrivateAcl (Join-Path $Data $dir) $sid 'Modify'
        }
        Set-PrivateAcl $ConfigPath $sid 'Read'
        Set-PrivateAcl $Identity $sid 'FullControl'
    }
    Set-AgentRecovery
    Start-Agent
    if ($reconnectGuard) { Wait-ReconnectGuard $reconnectGuard }
    Save-State ([pscustomobject]@{ active=$next; previous=$state.active; ws=$state.ws; sid=$sid; account=$Account; admin=($Account -eq 'LocalSystem') })
    if ($configBackup -and (Test-Path -LiteralPath $configBackup)) {
        Remove-Item -LiteralPath $configBackup -Force
    }
    $reconnectCleanup = $true
    Write-Output "$Action complete: $($next.id); SCM running"
} catch {
    try {
        Stop-Agent
        if ($promoteAdmin -and $ExistingAccount -ne 'LocalSystem') {
            Invoke-ServiceMethod (Get-ServiceRecord) 'Change' @{
                PathName=$oldCommand
                StartName=$ExistingAccount
                StartPassword=$null
            }
        } else {
            Invoke-ServiceMethod (Get-ServiceRecord) 'Change' @{ PathName=$oldCommand }
        }
        if ($promoteAdmin -and $configBackup -and (Test-Path -LiteralPath $configBackup)) {
            Copy-Item -LiteralPath $configBackup -Destination $ConfigPath -Force
            Set-PrivateAcl $ConfigPath $ExistingSid 'Read'
            Set-PrivateAcl $App $ExistingSid
            Set-PrivateAcl $Data $ExistingSid
            foreach ($dir in @('logs','workspace')) {
                Set-PrivateAcl (Join-Path $Data $dir) $ExistingSid 'Modify'
            }
            Set-PrivateAcl $Identity $ExistingSid 'FullControl'
        }
        if ($wasRunning) { Start-Agent }
        $reconnectCleanup = $true
        if ($configBackup -and (Test-Path -LiteralPath $configBackup)) {
            Remove-Item -LiteralPath $configBackup -Force
        }
    } catch { throw 'Upgrade/rollback failed AND restoration failed; inspect SCM before proceeding' }
    throw
} finally {
    if ($reconnectGuard -and $reconnectCleanup) { Remove-ReconnectGuard $reconnectGuard }
}
