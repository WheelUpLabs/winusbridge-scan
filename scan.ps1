<#
.SYNOPSIS
    winusbridge-scan — diagnose Windows Driver Policy enforcement on this system.

.DESCRIPTION
    Scans the CodeIntegrity Operational event log for Event IDs 3076 (audit) and
    3077 (block), identifies affected drivers and the policy that fired (with
    special handling for the April 2026 Vulnerable Driver Blocklist update,
    Policy ID {D2BDA982-CCF6-4344-AC5B-0B44427B6816}), reports system uptime and
    recent boot session count as a (rough) grace-period proxy, and returns an
    actionable verdict.

    What this is:
      - Read-only. Makes no changes to the system.
      - MIT-licensed open source — full source at github.com/WheelUpLabs/winusbridge-scan

    What this is NOT:
      - A fix. It only reports what Windows logged.
      - Authoritative on remaining grace time. Windows tracks the 100hr+3reboot
        countdown internally and does not expose its exact state; this script
        reports the closest observable proxies.

.PARAMETER Json
    Emit machine-readable JSON to stdout instead of the human-readable summary.

.EXAMPLE
    .\winusbridge-scan.ps1
    Scan and print human-readable report.

.EXAMPLE
    .\winusbridge-scan.ps1 -Json | ConvertFrom-Json
    Scan and emit JSON for programmatic consumption.

.NOTES
    Requires: Windows 10/11 or Windows Server 2019+. Must run as Administrator to
    read the CodeIntegrity Operational log.

    Exit codes:
      0  No risk found (no 3076/3077 events in the lookback window)
      1  Audit events present (driver(s) at risk; grace period remaining)
      2  Enforcement events present (driver(s) blocked; immediate fix needed)
      3  Cannot determine (e.g. not elevated, log inaccessible)

    Publisher: Wheel Up Labs (https://wheeluplabs.com)
    License: MIT
#>

[CmdletBinding()]
param(
    [switch]$Json,
    [int]$LookbackDays = 30
)

# ─── Constants ──────────────────────────────────────────────────────────────

# The Vulnerable Driver Blocklist policy GUID (April 2026 update).
# Source: support.microsoft.com/en-us/topic/april-2026-windows-security-updates-
#         introduce-protections-to-known-vulnerable-kernel-drivers-...
$VULNERABLE_DRIVER_BLOCKLIST_POLICY_ID = '{D2BDA982-CCF6-4344-AC5B-0B44427B6816}'

# General Windows Driver Policy audit/enforce GUIDs (per Microsoft Support).
$WINDOWS_DRIVER_POLICY_AUDIT_ID   = '{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}'
$WINDOWS_DRIVER_POLICY_ENFORCE_ID = '{8F9CB695-5D48-48D6-A329-7202B44607E3}'

# Audit-to-enforcement thresholds (for proxy estimate; Windows tracks the
# real state internally).
$ENFORCEMENT_UPTIME_HOURS = 100
$ENFORCEMENT_REBOOT_COUNT_CLIENT = 3
$ENFORCEMENT_REBOOT_COUNT_SERVER = 2

# ─── Helpers ────────────────────────────────────────────────────────────────

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SystemContext {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $isServer = $os -and $os.ProductType -ne 1

    $uptimeMinutes = 0
    if ($os) {
        $uptimeMinutes = [int]((Get-Date) - $os.LastBootUpTime).TotalMinutes
    }

    # Approximate boot count from System log "EventLog service started" events.
    # This is a proxy — Windows tracks the actual evaluation-window boot count
    # internally without exposing it.
    $sinceWhen = (Get-Date).AddDays(-$LookbackDays)
    $bootCount = 0
    try {
        $bootCount = (Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            Id = 6005
            StartTime = $sinceWhen
        } -ErrorAction Stop).Count
    } catch {
        # Log may be empty or filtered too tightly; report 0.
    }

    return [PSCustomObject]@{
        OsCaption         = if ($os) { $os.Caption } else { 'unknown' }
        OsVersion         = if ($os) { $os.Version } else { 'unknown' }
        OsBuildNumber     = if ($os) { $os.BuildNumber } else { 'unknown' }
        IsServer          = $isServer
        UptimeHours       = [math]::Round($uptimeMinutes / 60, 1)
        LastBootUpTime    = if ($os) { $os.LastBootUpTime } else { $null }
        BootCountLookback = $bootCount
        LookbackDays      = $LookbackDays
    }
}

function Get-CodeIntegrityEvents {
    param([int]$LookbackDays)
    $sinceWhen = (Get-Date).AddDays(-$LookbackDays)

    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-CodeIntegrity/Operational'
            Id = 3076, 3077
            StartTime = $sinceWhen
        } -ErrorAction Stop
        return $events
    } catch {
        if ($_.Exception.Message -like '*No events were found*') {
            return @()
        }
        throw
    }
}

function Resolve-EventDetails {
    param($Event)

    # Event payload xpath varies slightly by Windows version. We look for
    # common keys: file name, file path, policy ID, file hash.
    $xml = [xml]$Event.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) {
        if ($d.Name) {
            $data[$d.Name] = $d.'#text'
        }
    }

    $fileName = $data['FileNameLength'] # placeholder; real key varies
    foreach ($k in 'File Name','FileName','PolicyName','SI Signing Scenario','OriginalFileName') {
        if ($data.ContainsKey($k) -and $data[$k]) {
            $fileName = $data[$k]
            break
        }
    }
    if (-not $fileName) { $fileName = '(driver file name not present in event payload)' }

    $policyId = $null
    foreach ($k in 'PolicyGUID','PolicyID','PolicyId') {
        if ($data.ContainsKey($k) -and $data[$k]) {
            $policyId = $data[$k]
            break
        }
    }

    return [PSCustomObject]@{
        TimeCreated = $Event.TimeCreated
        EventId     = $Event.Id
        EventKind   = if ($Event.Id -eq 3077) { 'BLOCKED' } else { 'AUDIT' }
        FileName    = $fileName
        PolicyId    = $policyId
        IsVulnerableDriverBlocklist = ($policyId -eq $VULNERABLE_DRIVER_BLOCKLIST_POLICY_ID)
    }
}

function Estimate-RemainingGrace {
    param($SystemContext, $Events)

    # If any 3077 enforce event is present, the system is past evaluation for
    # that driver. No grace remains for it.
    $hasEnforce = ($Events | Where-Object { $_.EventId -eq 3077 } | Measure-Object).Count -gt 0
    if ($hasEnforce) {
        return 'IN_ENFORCEMENT'
    }

    $hasAudit = ($Events | Where-Object { $_.EventId -eq 3076 } | Measure-Object).Count -gt 0
    if (-not $hasAudit) {
        return 'NO_EVENTS'
    }

    # We're in audit mode. Provide proxy estimate; flag that Windows tracks the
    # real state internally and the counter resets on each violation.
    $rebootTarget = if ($SystemContext.IsServer) { $ENFORCEMENT_REBOOT_COUNT_SERVER } else { $ENFORCEMENT_REBOOT_COUNT_CLIENT }
    $hoursRemaining = [math]::Max(0, $ENFORCEMENT_UPTIME_HOURS - $SystemContext.UptimeHours)
    $rebootsRemaining = [math]::Max(0, $rebootTarget - $SystemContext.BootCountLookback)

    return [PSCustomObject]@{
        Status                = 'IN_AUDIT'
        UptimeProxyHoursLeft  = $hoursRemaining
        RebootProxyCountLeft  = $rebootsRemaining
        Note                  = 'These are proxies. Windows tracks the real countdown internally and resets it on each violating-driver load.'
    }
}

# ─── Main ───────────────────────────────────────────────────────────────────

if (-not (Test-IsElevated)) {
    if ($Json) {
        Write-Output (@{
            error = 'not_elevated'
            message = 'This script must be run from an elevated PowerShell session.'
        } | ConvertTo-Json -Depth 4)
    } else {
        Write-Host '[!] winusbridge-scan must be run as Administrator.' -ForegroundColor Red
        Write-Host '    Open PowerShell as Administrator and re-run.' -ForegroundColor Red
    }
    exit 3
}

$sys = Get-SystemContext

try {
    $rawEvents = Get-CodeIntegrityEvents -LookbackDays $LookbackDays
} catch {
    if ($Json) {
        Write-Output (@{
            error = 'log_read_failed'
            message = $_.Exception.Message
        } | ConvertTo-Json -Depth 4)
    } else {
        Write-Host "[!] Could not read CodeIntegrity Operational log: $($_.Exception.Message)" -ForegroundColor Red
    }
    exit 3
}

$resolved = @($rawEvents | ForEach-Object { Resolve-EventDetails -Event $_ })
$grace = Estimate-RemainingGrace -SystemContext $sys -Events $resolved

$vulnerableBlocklistHits = @($resolved | Where-Object { $_.IsVulnerableDriverBlocklist })
$blockedDrivers = @($resolved | Where-Object { $_.EventId -eq 3077 } | Select-Object -ExpandProperty FileName -Unique)
$auditedDrivers = @($resolved | Where-Object { $_.EventId -eq 3076 } | Select-Object -ExpandProperty FileName -Unique)

# Determine exit code + verdict.
$exitCode = 0
$verdict = 'NO_RISK_FOUND'
if (($resolved | Where-Object { $_.EventId -eq 3077 } | Measure-Object).Count -gt 0) {
    $exitCode = 2; $verdict = 'BLOCKED'
} elseif (($resolved | Where-Object { $_.EventId -eq 3076 } | Measure-Object).Count -gt 0) {
    $exitCode = 1; $verdict = 'AT_RISK_AUDIT'
}

# ─── Output ─────────────────────────────────────────────────────────────────

if ($Json) {
    $payload = [PSCustomObject]@{
        verdict             = $verdict
        exit_code           = $exitCode
        scanned_at          = (Get-Date).ToString('o')
        lookback_days       = $LookbackDays
        system              = $sys
        grace_estimate      = $grace
        audited_drivers     = $auditedDrivers
        blocked_drivers     = $blockedDrivers
        events              = $resolved
        vulnerable_blocklist_hits = $vulnerableBlocklistHits.Count
        documentation       = 'https://support.microsoft.com/en-us/windows/the-windows-driver-policy-ecd2a78c-750c-415d-93f2-e37302ce0443'
    }
    Write-Output ($payload | ConvertTo-Json -Depth 6)
    exit $exitCode
}

# Human-readable output.
function Write-Section($title) {
    Write-Host ''
    Write-Host "── $title ──" -ForegroundColor Cyan
}

Write-Host ''
Write-Host '┌─ winusbridge-scan ──────────────────────────────────────────┐' -ForegroundColor White
Write-Host '│ Diagnose Windows Driver Policy enforcement on this system   │' -ForegroundColor White
Write-Host '│ github.com/WheelUpLabs/winusbridge-scan (no longer updated) │' -ForegroundColor White
Write-Host '└─────────────────────────────────────────────────────────────┘' -ForegroundColor White

Write-Section 'System'
Write-Host ("  OS:           {0} (build {1})" -f $sys.OsCaption, $sys.OsBuildNumber)
Write-Host ("  Uptime:       {0} hours" -f $sys.UptimeHours)
Write-Host ("  Boots (last {0}d): {1}" -f $sys.LookbackDays, $sys.BootCountLookback)

Write-Section 'Verdict'
switch ($verdict) {
    'NO_RISK_FOUND' {
        Write-Host '  ✓ NO RISK FOUND' -ForegroundColor Green
        Write-Host '    No CodeIntegrity 3076/3077 events in the lookback window.'
        Write-Host '    Either no drivers on this system are affected, or events have aged out.'
    }
    'AT_RISK_AUDIT' {
        Write-Host '  ⚠ AT RISK — audit events present, enforcement is coming' -ForegroundColor Yellow
        Write-Host ("    {0} unique driver file(s) currently audited:" -f $auditedDrivers.Count)
        foreach ($d in $auditedDrivers) { Write-Host "      - $d" -ForegroundColor Yellow }
        if ($grace -is [PSCustomObject]) {
            Write-Host ''
            Write-Host '    Estimated grace remaining (PROXIES — Windows tracks the real state internally):'
            Write-Host ("      Uptime hours left:  ~{0}" -f $grace.UptimeProxyHoursLeft)
            Write-Host ("      Reboots left:       ~{0}" -f $grace.RebootProxyCountLeft)
            Write-Host ('      Note: each violating-driver load RESETS the countdown.') -ForegroundColor DarkGray
        }
    }
    'BLOCKED' {
        Write-Host '  ✗ BLOCKED — enforcement is active for at least one driver' -ForegroundColor Red
        Write-Host ("    {0} unique driver file(s) currently blocked:" -f $blockedDrivers.Count)
        foreach ($d in $blockedDrivers) { Write-Host "      - $d" -ForegroundColor Red }
    }
}

if ($vulnerableBlocklistHits.Count -gt 0) {
    Write-Section 'Vulnerable Driver Blocklist (April 2026)'
    Write-Host ("  {0} event(s) matched the Vulnerable Driver Blocklist policy" -f $vulnerableBlocklistHits.Count) -ForegroundColor Magenta
    Write-Host ("  ({0})" -f $VULNERABLE_DRIVER_BLOCKLIST_POLICY_ID) -ForegroundColor DarkGray
    Write-Host ''
    Write-Host '  This is the specific policy update from the April 14, 2026 cumulative'
    Write-Host '  that added kernel drivers like psmounterex.sys to the blocklist.'
}

Write-Section 'Next steps'
if ($exitCode -eq 0) {
    Write-Host '  Re-run this script after the next monthly'
    Write-Host '  Windows update — Microsoft adds drivers to the blocklist over time.'
} else {
    Write-Host '  One possible fix path is a WinUSB rebind.'
    Write-Host ''
    Write-Host '  TL;DR — rebind the device to in-box winusb.sys + reimplement the vendor'
    Write-Host '  init in user mode. No kernel signing, no Secure Boot changes, no policy'
    Write-Host '  edits. Works for bulk/interrupt transfers + USB classes WinUSB cleanly'
    Write-Host '  handles. Does NOT work for iso timing, ring-0 IOCTLs, or exclusive-access'
    Write-Host '  kernel semantics.'
}

Write-Host ''
exit $exitCode
