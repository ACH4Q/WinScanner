# WinScanner-POC

Local Windows vulnerability scanner: one command, optional internet update, JSON report.

## Quick start

```bash
cd WinScanner && dotnet build
cd ..
./winscanner -o report.json
```

Choose **1** (internet: update CISA threats, then scan) or **2** (offline: local `vulns.json` only).

Windows: `winscanner.cmd -o report.json`

## Commands

| Command | Purpose |
|---------|---------|
| `./winscanner -o report.json` | Interactive: internet or offline, then scan |
| `./winscanner -o report.json --online` | Update threats from CISA KEV, then scan |
| `./winscanner -o report.json --offline` | Offline scan only |
| `./winscanner --help` | Help |
| `./winscanner --version` | Version (0.7.0) |

`-o` is required. The `scan` subcommand is not needed.

## Internet vs offline

| Mode | Network | Threat data |
|------|---------|-------------|
| **With internet** (menu `1` or `--online`) | Yes — CISA KEV download | `vulns.json` updated in-app |
| **Without internet** (menu `2` or `--offline`) | No | Local `vulns.json` |

The scan reads the machine locally (registry, WMI). Only the optional threat update uses the network.

## What’s included

- Registry / WMI inventory and Windows hardening checks
- Threat matching against local `vulns.json` (optional CISA KEV refresh)
- Risk scoring and structured JSON reporting
- Unit tests under `WinScanner.Tests`
- Deploy helpers in `deploy/` and enrichment scripts in `scripts/`

## Report output

Schema **0.6**: `executiveSummary`, `inventory`, `findings`, `criticalFindings`, `installedHotfixes`, `osPatchPosture`, `unsupportedSoftware`, `detectionSources`, `configurationDrift`.

## Optional PowerShell scripts

Built-in internet mode covers CISA KEV. Optional extra enrichment:

```powershell
.\scripts\Refresh-ThreatsFromNvd.ps1
.\scripts\Refresh-ThreatsFromMsrc.ps1
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Error |
| 2 | Invalid usage (missing `-o` or bad flags) |

## Requirements

- **Build:** .NET 8 SDK  
- **Real scan:** Windows  
- **Linux/macOS:** build and tests only  
