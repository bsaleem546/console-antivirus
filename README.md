# Antivirus — Terminal-Based Malware & Disk Health Scanner

A production-grade Windows terminal antivirus built with .NET 9. Detects malware using a three-layer local engine (hash lookup → YARA rules → heuristics), scans in four modes, and checks disk health via S.M.A.R.T. and CHKDSK.

---

## Requirements

- Windows 10/11
- [.NET 9 SDK](https://dotnet.microsoft.com/download/dotnet/9)

---

## Build & Run

```powershell
# Build
dotnet build

# Run
dotnet run -- <command> [options]

# Build release binary
dotnet build -c Release
```

---

## Commands

### `scan` — Scan for malware

```powershell
# Quick scan — common infection hotspots (Temp, Downloads, AppData, Startup)
dotnet run -- scan --quick

# Infostealer scan — browsers, wallets, Discord tokens (RECOMMENDED)
dotnet run -- scan --stealer

# Full system scan — all fixed drives (slow)
dotnet run -- scan --full

# Scan a specific file or folder
dotnet run -- scan --path "C:\Users\Bilal\Downloads"
dotnet run -- scan --path "C:\suspicious.exe"
```

**Infostealer scan targets:**
- Chrome, Edge, Brave, Opera — `Login Data`, `Cookies`, `Web Data`
- Firefox profiles
- Discord, DiscordCanary — token storage
- Exodus, Electrum, Ethereum wallets
- Downloads and Temp folders

**Detection layers (in order):**
1. **Hash** — SHA-256 lookup against known malware database
2. **YARA** — Pattern rules for infostealer families, ransomware, obfuscation
3. **Heuristic** — High entropy, PE header mismatch, suspicious strings

---

### `disk` — Check disk health

```powershell
# Check all drives (S.M.A.R.T. + CHKDSK)
dotnet run -- disk

# Check a specific drive
dotnet run -- disk --drive C
dotnet run -- disk --drive D
```

Reports: drive model, S.M.A.R.T. status, bad sector count.

---

### `update` — Download ClamAV virus definitions

```powershell
dotnet run -- update
```

Downloads `main.cvd` and `daily.cvd` from ClamAV and extracts MD5 hash signatures into the local database. Run this before your first scan for best coverage.

```powershell
dotnet run -- update --force   # Force re-download even if definitions are recent
```

---

### `quarantine` — Manage quarantined files

```powershell
# List all quarantined files
dotnet run -- quarantine --list

# Restore a file by ID (first 8 chars shown in list)
dotnet run -- quarantine --restore <id>

# Permanently delete a quarantined file
dotnet run -- quarantine --delete <id>
```

Quarantined files are AES-encrypted and stored in `%AppData%\Antivirus\Quarantine\`.

---

### `report` — View scan reports

```powershell
# Show the most recent scan report
dotnet run -- report --last
```

Reports are saved automatically after every scan to `%AppData%\Antivirus\Reports\scan-<timestamp>.json`.

---

## Understanding Scan Results

| Severity | Meaning | Action |
|---|---|---|
| **THREAT / Critical** | Hash matched known malware | Quarantine immediately |
| **THREAT / High** | YARA rule matched (strong indicator) | Investigate, likely quarantine |
| **WARN / Medium** | Heuristic flag (suspicious pattern) | Review manually — may be false positive |

### Common false positives

| Warning | Likely cause |
|---|---|
| `'bitcoin'` in Chrome/Edge cache | Ad-blocker filter rules (uBlock, ABP) that block crypto scam ads |
| `'cscript'`, `'wscript'` in browser cache | Web apps (GitHub, dev tools) referencing Windows script names |
| `'grabber'` in browser/Edge cache | UI libraries using "grabber" for drag handles |
| `'private key'` in Chrome cache | Crypto web apps (Binance, MetaMask) |
| High entropy `.exe` in Temp | Legitimate compressed installers (VSCode, Postman, Warp) |
| PE header in `.tmp` / `.node` files | InnoSetup temp files, Node.js native modules |

> **Rule of thumb:** A WARN in a browser cache file from a site you recognize is almost always a false positive. A WARN in an unknown `.exe` or `.bat` in Temp or Downloads deserves closer inspection.

---

## YARA Rules

Rules are in `signatures/rules/`. Two rule sets are included:

**`baseline.yar`** — General malware:
- `SuspiciousCmd` — PowerShell/cmd obfuscation
- `EmbeddedExecutable` — PE header in non-executable
- `RansomwareStrings` — Encryption demand indicators
- `SuspiciousAutoRun` — Registry persistence

**`infostealers.yar`** — Infostealer families:
- `InfostealerBrowserCredentials` — Browser credential path access
- `InfostealerWalletTheft` — Crypto wallet targeting
- `InfostealerTelegramExfil` — Telegram bot exfiltration
- `InfostealerDiscordExfil` — Discord webhook exfiltration
- `InfostealerDiscordTokenGrab` — Discord token theft
- `InfostealerScreenCapture` — Keylogging / screen capture APIs
- `InfostealerClipboardHijack` — Clipboard monitoring
- `InfostealerRedlineStealer` — Redline family
- `InfostealerRaccoonStealer` — Raccoon family
- `InfostealerVidarStealer` — Vidar/Arkei family
- `InfostealerSystemFingerprint` — HWID + IP geolocation combo

Add custom `.yar` files to `signatures/rules/` — they are picked up automatically.

---

## Configuration

Settings are in `appsettings.json`:

```json
{
  "Antivirus": {
    "SignaturesPath": "signatures",
    "QuarantinePath": "%AppData%/Antivirus/Quarantine",
    "ScanParallelism": 4,
    "ExcludedPaths": [],
    "ExcludedExtensions": []
  }
}
```

---

## Project Structure

```
antivirus/
├── Commands/           CLI command handlers
├── Config/             App options / settings
├── Disk/               S.M.A.R.T. reader, CHKDSK runner
├── Engine/             File scanner, scan orchestrator, quarantine, heuristics
├── Models/             Data types (ThreatEntry, ScanResult, etc.)
├── Signatures/         Hash database, YARA engine, ClamAV updater
├── UI/                 Spectre.Console renderers
├── signatures/rules/   YARA rule files (.yar)
├── Program.cs          Entry point + DI wiring
└── appsettings.json    Configuration
```

---

## Tests

```powershell
dotnet test
```

16 unit tests covering hash database, YARA engine, heuristic analyzer, file scanner, and quarantine manager.
