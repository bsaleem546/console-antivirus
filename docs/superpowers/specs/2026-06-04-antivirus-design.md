# Antivirus System — Design Spec
**Date:** 2026-06-04  
**Status:** Approved

## Overview

A production-grade, terminal-based antivirus system built in .NET 9. Detects malware using a three-layer local engine (hash lookup, YARA rules, heuristics), scans in three modes (quick/full/custom), checks disk health via S.M.A.R.T. and CHKDSK, and presents results through a styled Spectre.Console UI. No cloud dependencies — fully offline-capable, with an optional `--update` command to pull ClamAV definitions.

---

## Architecture

Six independent components communicating through well-defined interfaces:

| Component | Responsibility |
|---|---|
| **CLI Layer** | Parses commands, wires up DI, dispatches to commands |
| **Scan Engine** | Orchestrates file scanning across all detection layers |
| **Disk Health** | Reads S.M.A.R.T. data, runs CHKDSK, maps bad sectors |
| **Signature DB** | Stores/queries hashes and YARA rules; handles ClamAV updates |
| **UI Layer** | Spectre.Console progress, tables, panels |
| **Config** | appsettings.json, exclusion lists, quarantine path, scan profiles |

---

## CLI Commands

```
antivirus scan --quick                        # Scan hotspot locations
antivirus scan --full                         # Scan all drives
antivirus scan --path <dir>                   # Scan specific path
antivirus disk --check [--drive C]            # Disk health report
antivirus update [--force]                    # Pull latest ClamAV definitions
antivirus report --last                       # Show last scan report
antivirus quarantine --list                   # List quarantined files
antivirus quarantine --restore <id>           # Restore a quarantined file
antivirus quarantine --delete <id>            # Permanently delete
```

---

## Scan Modes

**Quick Scan** — targets infection hotspots:
- `%TEMP%`, `%APPDATA%\Roaming`, `%LOCALAPPDATA%`
- `Downloads`, `Desktop`
- Windows Startup folders (`HKCU/HKLM Run` registry keys resolved to paths)
- Currently running process images

**Full Scan** — recursive scan of all logical drives, parallelized per drive, skips locked system files gracefully.

**Custom Scan** — user-supplied file or directory path, recursive by default, optional `--depth` limit.

---

## Detection Pipeline (per file)

Each file passes through three layers in order. A hit at any layer flags the file.

### Layer 1 — Hash Lookup
- Compute SHA-256 of file
- Check against `signatures/hashes.db` (LiteDB or flat binary index)
- Bundled set: ~500k known malware hashes (sourced from MalwareBazaar + ClamAV)
- O(1) lookup via HashSet in memory

### Layer 2 — YARA Rules
- Run bundled `.yar` rule files against file bytes
- Rules cover: ransomware, trojans, macro viruses, exploit shellcode, packers
- ~200 curated rules shipped with the project
- ClamAV `.cvd` update also extracts YARA-compatible signatures

### Layer 3 — Heuristics
- File entropy analysis (high entropy → likely packed/encrypted)
- PE header anomalies (mismatched sections, suspicious imports)
- Embedded scripts in non-script files
- Extension/content mismatch (e.g. `.jpg` with PE header)
- Suspicious strings (known C2 domains, registry persistence keys)

---

## Disk Health

Uses two data sources:

1. **S.M.A.R.T. via WMI** (`Win32_DiskDrive`, `MSStorageDriver_FailurePredictStatus`) — reads reallocated sector count, pending sectors, uncorrectable errors. Requires no admin on most systems.
2. **CHKDSK** — spawned as a child process (`chkdsk /scan /perf`) on target drive, output parsed for bad cluster count and filesystem errors. Requires admin.

Output: a disk health panel showing drive-by-drive status (Healthy / Warning / Critical).

---

## Quarantine

Detected threats are moved (not copied) to `%APPDATA%\Antivirus\Quarantine\<guid>\`. Each quarantined file gets a `.meta` JSON sidecar with: original path, detection reason, timestamp, SHA-256, threat name. Files are AES-256 encrypted at rest so they cannot execute accidentally.

---

## Signature Updates (`antivirus update`)

1. Download `main.cvd` and `daily.cvd` from ClamAV mirrors
2. Extract hash list and convert to internal binary format
3. Extract YARA-compatible signatures
4. Atomically replace `signatures/` directory
5. Ships with a bundled baseline so the tool works on first run without internet

---

## Terminal UI

Built with **Spectre.Console**:
- Spinner + live file counter during scan
- Colored threat rows (red = threat, orange = warning, green = clean)
- Summary table at end: files scanned, threats, warnings, scan time
- Disk health panel with S.M.A.R.T. attribute table

---

## Project Structure

```
antivirus/
├── Program.cs                  # Entry point, DI setup
├── Commands/
│   ├── ScanCommand.cs
│   ├── DiskCommand.cs
│   ├── UpdateCommand.cs
│   ├── ReportCommand.cs
│   └── QuarantineCommand.cs
├── Engine/
│   ├── ScanOrchestrator.cs
│   ├── FileScanner.cs
│   ├── HeuristicAnalyzer.cs
│   └── QuarantineManager.cs
├── Signatures/
│   ├── SignatureStore.cs
│   ├── HashDatabase.cs
│   ├── YaraEngine.cs
│   └── ClamAvUpdater.cs
├── Disk/
│   ├── SmartReader.cs
│   ├── ChkdskRunner.cs
│   └── DiskHealthReporter.cs
├── UI/
│   ├── ScanProgressRenderer.cs
│   ├── ThreatTableRenderer.cs
│   └── DiskHealthRenderer.cs
├── Models/
│   ├── ScanResult.cs
│   ├── ThreatEntry.cs
│   ├── DiskHealthReport.cs
│   └── QuarantineEntry.cs
├── Config/
│   └── AntivirusOptions.cs
├── appsettings.json
└── signatures/
    ├── hashes.db
    └── rules/
        └── *.yar
```

---

## NuGet Packages

| Package | Purpose |
|---|---|
| `Spectre.Console` | Terminal UI |
| `System.CommandLine` | CLI parsing |
| `dnYara` | YARA rule engine (.NET bindings) |
| `Microsoft.Extensions.DependencyInjection` | DI container |
| `Microsoft.Extensions.Configuration.Json` | appsettings.json |
| `Microsoft.Extensions.Logging` | Structured logging |

---

## Non-Goals (v1)

- No real-time file system watcher (service mode deferred to v2)
- No cloud/VirusTotal lookup
- No GUI
- No auto-quarantine without user confirmation (flag only by default)
