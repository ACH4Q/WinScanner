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

Full steps: [`docs/QUICK-START.md`](docs/QUICK-START.md)

## One-command reference

| Command | Purpose |
|---------|---------|
| `./winscanner -o report.json` | Interactive: internet or offline, then scan |
| `./winscanner -o report.json --online` | Update threats from CISA KEV, then scan |
| `./winscanner -o report.json --offline` | Offline scan only |
| `./winscanner --help` | Help |
| `./winscanner --version` | Version (0.7.0) |

`-o` is required. The `scan` subcommand is not needed.

## Internet vs offline

| Mode | Network during run | Threat data |
|------|-------------------|-------------|
| **With internet** (menu `1` or `--online`) | Yes — CISA KEV download | `vulns.json` updated automatically |
| **Without internet** (menu `2`, `--offline`, or default in scripts) | No | Uses `vulns.json` beside the executable |

The scan itself always reads the machine locally (registry, WMI). Only the optional threat update step uses the network.

## Documentation

| Audience | Document |
|----------|----------|
| **Start here** | [`docs/QUICK-START.md`](docs/QUICK-START.md) |
| **Ashraf (review pack)** | [`docs/for-ashraf/README.md`](docs/for-ashraf/README.md) |
| **Personal study guide** | [`docs/COMPLETE-GUIDE-FROM-DAY-ONE.md`](docs/COMPLETE-GUIDE-FROM-DAY-ONE.md) |
| **Architecture** | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Modules** | [`docs/MODULES.md`](docs/MODULES.md) |
| **Demo / QA** | [`docs/DEMO.md`](docs/DEMO.md) |
| **Task Scheduler** | [`docs/SCHEDULED-SCANS.md`](docs/SCHEDULED-SCANS.md) |
| **Project diaries** | [`reports/README.md`](reports/README.md) |

## Report output

Schema **0.6** includes: `executiveSummary`, `inventory`, `findings`, `criticalFindings`, `installedHotfixes`, `osPatchPosture`, `unsupportedSoftware`, `detectionSources`, `configurationDrift`.

## Optional: advanced threat refresh (PowerShell)

Built-in internet mode updates **CISA KEV** inside the app. For NVD/MSRC enrichment, run separately on a connected machine:

```powershell
.\scripts\Refresh-ThreatsFromNvd.ps1
.\scripts\Refresh-ThreatsFromMsrc.ps1
```

Legacy KEV-only script: `.\scripts\Refresh-ThreatsFromKev.ps1`

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Error |
| 2 | Invalid usage (missing `-o` or bad flags) |

## Requirements

- **Build / dev:** .NET 8 SDK  
- **Real scan:** Windows (registry + WMI)  
- **Linux/macOS:** build and tests only; scan returns empty inventory  
