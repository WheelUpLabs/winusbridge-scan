# winusbridge-scan

Free, read-only PowerShell diagnostic for the April 2026 Windows driver-blocking issue (Vulnerable Driver Blocklist update, [KB5083769](https://support.microsoft.com/en-us/topic/april-2026-windows-security-updates-introduce-protections-to-known-vulnerable-kernel-drivers-1f8aaf7c-d4ac-4e02-be1d-b63c1b1aa9d0), Event IDs 3076 and 3077).

Scans the **CodeIntegrity Operational** event log for the Vulnerable Driver Blocklist policy ID `{D2BDA982-CCF6-4344-AC5B-0B44427B6816}`, identifies affected drivers, estimates remaining grace period before audit→enforcement, and returns an actionable verdict.

## What this is

- **Read-only.** No changes to the system.
- **MIT-licensed.** See [LICENSE](LICENSE).
- **Open source.** Read [`scan.ps1`](scan.ps1) before you run it.

## What this is NOT

- A fix. To remediate, see [winusbridge.com/pattern](https://winusbridge.com/pattern).
- Authoritative on remaining grace time. Windows tracks the 100hr+3-reboot countdown internally and does not expose its exact state; this script reports the closest observable proxies (system uptime + recent boot count) and is explicit about that.

## Use

From an **elevated** PowerShell session (the CodeIntegrity Operational log requires Administrator).

Fetch and run directly from this repo (verifiable source):

```powershell
irm https://raw.githubusercontent.com/WheelUpLabs/winusbridge-scan/main/scan.ps1 | iex
```

Or via the short URL (same file, served from `winusbridge.com`):

```powershell
irm https://winusbridge.com/scan.ps1 | iex
```

Download and inspect first (recommended for any `iex`-style execution on a production machine):

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/WheelUpLabs/winusbridge-scan/main/scan.ps1 -OutFile winusbridge-scan.ps1
# Read it
.\winusbridge-scan.ps1
```

Machine-readable JSON output:

```powershell
.\winusbridge-scan.ps1 -Json | ConvertFrom-Json
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No risk found (no 3076/3077 events in the lookback window) |
| 1 | Audit events present (driver(s) at risk; grace period remaining) |
| 2 | Enforcement events present (driver(s) blocked; immediate fix needed) |
| 3 | Cannot determine (not elevated / log inaccessible) |

## Parameters

| Parameter | Default | Effect |
|---|---|---|
| `-Json` | (off) | Emit JSON to stdout instead of the human-readable report. |
| `-LookbackDays` | 30 | How far back to scan the CodeIntegrity Operational log. |

## Requirements

Windows 10/11 or Windows Server 2019+. Must run as Administrator.

## Background

The April 14, 2026 Windows cumulative updates (KB5083769 for 24H2/25H2, KB5082052 for 23H2) added drivers to Microsoft's Vulnerable Driver Blocklist. Per Microsoft's [Windows Driver Policy](https://support.microsoft.com/en-us/windows/the-windows-driver-policy-ecd2a78c-750c-415d-93f2-e37302ce0443) documentation, the policy starts in audit mode (drivers load but get logged as Event 3076) and transitions automatically to enforcement (Event 3077, driver refused to load) after roughly 100 hours of active uptime plus 3 reboots (2 on Windows Server) without a policy violation. A detected violation **resets** the countdown — reproducing the failure to debug it inadvertently extends grace.

Read the full explanation at [winusbridge.com/pattern](https://winusbridge.com/pattern), or filter your specific device at [winusbridge.com/decision-tree](https://winusbridge.com/decision-tree).

---

Published by [Wheel Up Labs](https://wheeluplabs.com).
