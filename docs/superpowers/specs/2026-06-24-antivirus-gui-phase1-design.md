# AntivirusGUI — Phase 1 Design Spec

**Date:** 2026-06-24  
**Status:** Approved  
**Scope:** Phase 1 of a multi-phase enterprise-grade WPF antivirus GUI

---

## Overview

Build a standalone WPF desktop application (`AntivirusGUI`) that provides a professional security dashboard over the existing terminal antivirus engine. The GUI is a visual layer — it does not duplicate engine logic. Shared interfaces and models are extracted into an `AntivirusCore` class library referenced by both projects.

The terminal CLI (`antivirus/`) is never modified. It continues to work identically.

---

## Solution Structure

```
antivirus.sln
├── antivirus/                         ← existing terminal CLI (net9.0, untouched)
│   └── [references AntivirusCore]     ← replaces local model/interface files
├── AntivirusCore/                     ← NEW shared class library (net9.0)
│   ├── Models/
│   │   ├── ScanResult.cs
│   │   ├── ThreatEntry.cs
│   │   ├── QuarantineEntry.cs
│   │   └── DiskHealthReport.cs
│   ├── Interfaces/
│   │   ├── IScanOrchestrator.cs
│   │   ├── IQuarantineManager.cs
│   │   ├── IFileScanner.cs
│   │   ├── IHeuristicAnalyzer.cs
│   │   ├── ISignatureStore.cs
│   │   ├── IHashDatabase.cs
│   │   ├── IYaraEngine.cs
│   │   ├── ISmartReader.cs
│   │   └── IDiskHealthReporter.cs
│   └── AntivirusCore.csproj
└── AntivirusGUI/                      ← NEW WPF app (net9.0-windows)
    ├── App.xaml / App.xaml.cs
    ├── MainWindow.xaml / .cs
    ├── Views/
    │   ├── DashboardView.xaml
    │   ├── ScanView.xaml
    │   ├── QuarantineView.xaml
    │   ├── ProcessMonitorView.xaml
    │   ├── SystemHealthView.xaml
    │   └── SettingsView.xaml
    ├── ViewModels/
    │   ├── MainViewModel.cs
    │   ├── DashboardViewModel.cs
    │   ├── ScanViewModel.cs
    │   ├── QuarantineViewModel.cs
    │   ├── ProcessMonitorViewModel.cs
    │   ├── SystemHealthViewModel.cs
    │   └── SettingsViewModel.cs
    ├── Services/
    │   ├── Interfaces/
    │   │   ├── INavigationService.cs
    │   │   ├── IGuiScanService.cs
    │   │   ├── IGuiQuarantineService.cs
    │   │   ├── IProcessMonitorService.cs
    │   │   ├── ISystemHealthService.cs
    │   │   └── ISettingsService.cs
    │   ├── NavigationService.cs
    │   ├── GuiScanService.cs
    │   ├── GuiQuarantineService.cs
    │   ├── ProcessMonitorService.cs
    │   ├── SystemHealthService.cs
    │   └── SettingsService.cs
    ├── Controls/
    │   ├── ProtectionRing.xaml       ← animated SVG-style protection status ring
    │   ├── SeverityBadge.xaml        ← colored threat severity indicator
    │   ├── StatCard.xaml             ← reusable metric card widget
    │   ├── NavItem.xaml              ← sidebar navigation item
    │   └── ScanLogViewer.xaml        ← scrolling live scan log
    ├── Themes/
    │   ├── Dark.xaml
    │   ├── Light.xaml
    │   └── Colors.xaml
    ├── Models/
    │   ├── NavigationItem.cs
    │   ├── ProcessEntry.cs
    │   ├── HealthMetric.cs
    │   └── NotificationMessage.cs
    ├── Database/
    │   ├── AppDbContext.cs
    │   ├── Entities/
    │   │   ├── ScanHistoryRecord.cs
    │   │   └── SettingsEntry.cs
    │   └── Migrations/
    ├── Converters/
    │   ├── BoolToColorConverter.cs
    │   ├── ThreatSeverityToColorConverter.cs
    │   └── BytesToMbConverter.cs
    └── AntivirusGUI.csproj
```

---

## Technology Stack

| Package | Version | Purpose |
|---|---|---|
| `CommunityToolkit.Mvvm` | 8.x | `ObservableObject`, `RelayCommand`, source generators |
| `Microsoft.Extensions.DependencyInjection` | 9.x | DI container |
| `Microsoft.Extensions.Hosting` | 9.x | Host lifetime management |
| `Microsoft.EntityFrameworkCore.Sqlite` | 9.x | SQLite persistence |
| `LiveChartsCore.SkiaSharpView.WPF` | 2.x | Charts (health gauges, scan stats) |
| `Microsoft.Extensions.Options` | 9.x | Options pattern for settings |

---

## Architecture: MVVM + Clean Layers

```
View (XAML) ──binds──▶ ViewModel ──calls──▶ GUI Service ──calls──▶ AntivirusCore Interface
                                                                          │
                                                              Engine Implementation
                                                         (ScanOrchestrator, QuarantineManager, etc.)
```

**Rules:**
- Views have zero business logic. No code-behind except wiring `DataContext`.
- ViewModels are unaware of UI controls. They expose `ObservableProperty` and `RelayCommand`.
- GUI Services adapt `AntivirusCore` interfaces for WPF concerns: `IProgress<T>`, `CancellationToken`, thread marshalling.
- All inter-layer communication via interfaces. No concrete type references across layer boundaries.

**Navigation:** `INavigationService` swaps a `ContentControl` in `MainWindow` to the requested View. The sidebar binds to `ObservableCollection<NavigationItem>` in `MainViewModel`.

**Threading:** All `AntivirusCore` calls run on background threads. Results marshalled to UI thread via `Application.Current.Dispatcher.InvokeAsync`.

---

## Module Designs

### 1. Dashboard

**Layout:**
- Left: collapsible icon sidebar (64px collapsed, 220px expanded)
- Center-top: animated `ProtectionRing` control (green/yellow/red based on protection state)
- Center-mid: 4 `StatCard` widgets — Real-Time Protection | Last Scan Time | Threats Found | Files Scanned
- Center-bottom: 3 locked "coming soon" cards for Firewall, Web Shield, Ransomware Protection
- Right: Recent Activity timeline (last 10 events from SQLite `ScanHistoryRecord`)

**Protection State Logic:**
- `Protected` (green): last scan < 7 days ago AND no active threats
- `Warning` (yellow): last scan > 7 days ago OR quarantine has items
- `At Risk` (red): engine unreachable OR active threats detected

**ViewModel:** `DashboardViewModel` loads history from `ISettingsService` and quarantine count from `IGuiQuarantineService` on activation.

---

### 2. Smart Scan

**Scan Types:** Quick | Full System | Custom Path (folder picker dialog)

**State Machine:**
```
Idle ──[Start]──▶ Running ──[Pause]──▶ Paused ──[Resume]──▶ Running
                     │                                           │
                  [Cancel]                                   [Cancel]
                     ▼                                           ▼
                 Cancelled                                  Cancelled
                     │
                  [Complete]
                     ▼
                 Completed
```

**UI Elements:**
- Scan type radio buttons (disabled while running)
- Animated progress bar (indeterminate during startup, determinate once file count known)
- Files/sec counter + elapsed timer (`DispatcherTimer` at 1s interval)
- Scrolling live log: last 50 file paths reported via `IProgress<string>`
- Results panel (slides up on completion): threat badges, warning count, clean file count
- Action buttons: Quarantine All Threats | Export CSV | Scan Again

**Pause/Resume Implementation:**
```csharp
// ScanViewModel holds:
CancellationTokenSource _cts;
SemaphoreSlim _pauseSemaphore = new(1, 1);
// IProgress<string> wrapper checks _pauseSemaphore before reporting
```

**Persistence:** On completion, writes `ScanHistoryRecord` to SQLite.

---

### 3. Quarantine Center

**Data Source:** `IGuiQuarantineService` → `IQuarantineManager.ListAsync()`

**Table Columns:**
| Column | Source Field |
|---|---|
| File Name | `Path.GetFileName(OriginalPath)` |
| Original Location | `OriginalPath` |
| Threat Name | `ThreatName` |
| Date Quarantined | `QuarantinedAt` (formatted local time) |
| SHA-256 | `Sha256` (truncated to 16 chars + tooltip) |
| Actions | Restore / Delete buttons |

**Features:**
- Multi-select with checkboxes
- Bulk Delete with confirmation dialog
- Restore shows warning: "Restoring this file may put your system at risk. Continue?"
- Empty state illustration when quarantine is empty

---

### 4. Process Monitor

**Data Source:** `System.Diagnostics.Process.GetProcesses()` polled every 2s via `DispatcherTimer`

**Table Columns:** Name | PID | CPU% | RAM (MB) | Path | Risk | Actions

**Risk Scoring (per process):**
- Path contains `Temp` or `AppData\Local\Temp` → yellow (Suspicious)
- No valid publisher signature (checked via `FileVersionInfo`) → orange (Unknown)
- Path matches known system paths → green (Trusted)
- Unknown → grey (Unclassified)

**Actions per row:**
- Scan Process: calls `IFileScanner.ScanFileAsync` on executable path, shows result toast
- Kill Process: `process.Kill()` with confirmation dialog

**Performance:** CPU% computed as delta between two `Process.TotalProcessorTime` samples 1s apart, divided by `Environment.ProcessorCount`.

---

### 5. System Health Monitor

**Data Sources:**
- CPU: `PerformanceCounter("Processor", "% Processor Time", "_Total")`
- RAM: `MemoryStatus` via P/Invoke `GlobalMemoryStatusEx`
- Disk SMART: `IDiskHealthReporter` (existing engine)

**Displayed Metrics:**
- CPU usage arc gauge (LiveCharts)
- RAM bar: used / total in GB
- Per-drive: Drive letter, SMART status, temperature (°C), health score
- Overall **Health Score** (0–100): `(100 - cpuLoad) * 0.3 + ramFreePercent * 0.3 + avgDiskHealth * 0.4`

**Refresh:** Every 5 seconds via `DispatcherTimer`. Charts animate on update.

---

### 6. Settings Panel

**Tabs:** General | Scanning | Notifications

**General:**
- Theme toggle (Dark / Light) — applies immediately via `ResourceDictionary` swap
- Run at Windows startup (writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
- Language (English only in Phase 1, dropdown present for future)

**Scanning:**
- Heuristic level: Off / Low / Medium / High (maps to `AntivirusOptions.HeuristicLevel`)
- Scan parallelism: slider 1–16 (maps to `AntivirusOptions.ScanParallelism`)
- Excluded paths: editable list with Add/Remove buttons
- Excluded extensions: tag input

**Notifications:**
- Toast on scan complete: toggle
- Sound on threat detected: toggle

**Persistence:** All settings stored in SQLite `SettingsEntry` table (key/value). Loaded at startup by `ISettingsService`, injected into `AntivirusOptions` before engine initialization.

---

## Theming

Two resource dictionaries: `Dark.xaml` and `Light.xaml`. Both define the same resource keys:

```
Background.Primary, Background.Secondary, Background.Card
Text.Primary, Text.Secondary, Text.Muted
Accent.Green, Accent.Yellow, Accent.Red, Accent.Blue
Border.Default, Border.Subtle
```

Switching theme at runtime:
```csharp
var dict = new ResourceDictionary { Source = new Uri($"Themes/{theme}.xaml", UriKind.Relative) };
Application.Current.Resources.MergedDictionaries[0] = dict;
```

Default: Dark theme.

---

## Database Schema (SQLite)

**ScanHistoryRecord**
```
Id (int PK), ScanType (string), StartedAt (datetime), FinishedAt (datetime),
FilesScanned (long), ThreatCount (int), WarningCount (int), ErrorCount (int)
```

**SettingsEntry**
```
Key (string PK), Value (string), UpdatedAt (datetime)
```

---

## Data Flow

```
User clicks "Start Quick Scan"
    → ScanViewModel.StartScanCommand executes
    → IGuiScanService.StartQuickScanAsync(progress, ct)
    → IScanOrchestrator.QuickScanAsync(progress, ct)
    → IProgress<string> callback fires per file
    → ScanViewModel.OnProgress(file) called on background thread
    → Dispatcher.InvokeAsync(() => LiveLog.Add(file))
    → View updates scrolling log
    → On completion: ScanResult returned
    → ScanViewModel writes ScanHistoryRecord to SQLite
    → ResultsPanel becomes visible
```

---

## Error Handling

- Engine not available (signatures missing, etc.): Dashboard shows "Engine Offline" warning card. Scan button disabled with tooltip explaining issue.
- Scan error on individual file: logged to `ScanResult.Errors`, shown as collapsible error count in results panel. Never crashes the scan.
- Quarantine restore failure: toast notification with error message.
- Database unavailable: app falls back to in-memory settings. Warning shown in Settings tab.

---

## Out of Scope (Phase 1)

The following modules are visible on the Dashboard as locked cards but not implemented:

- Firewall Module
- Web Protection
- Ransomware Protection
- USB Protection
- Scheduled Scans
- Reporting Center (PDF/Excel export)
- Notification Center (toast history)
- Update Center (ClamAV UI)
- Startup Manager
- History Center (searchable)
- License Management
- Advanced Logging UI

---

## Phase 2+ Integration Points

Each locked module has a stub `IModule` interface and a `ComingSoonView` placeholder registered in DI, making Phase 2 additions drop-in without touching existing code.

---

## Success Criteria

- Terminal CLI (`antivirus/`) builds and runs identically after `AntivirusCore` extraction
- GUI builds with `dotnet build AntivirusGUI`
- Dashboard loads in < 500ms on startup
- Scan progress updates in real-time with no UI freeze
- Theme switch applies instantly without restart
- Quarantine list reflects actual quarantine directory state
- All 6 Phase 1 modules navigable from sidebar
