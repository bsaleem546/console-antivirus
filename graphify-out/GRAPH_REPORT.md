# Graph Report - antivirus  (2026-06-24)

## Corpus Check
- 38 files · ~12,504 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 258 nodes · 423 edges · 18 communities (17 shown, 1 thin omitted)
- Extraction: 100% EXTRACTED · 0% INFERRED · 0% AMBIGUOUS
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `a11af216`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- [[_COMMUNITY_Community 0|Community 0]]
- [[_COMMUNITY_Community 1|Community 1]]
- [[_COMMUNITY_Community 2|Community 2]]
- [[_COMMUNITY_Community 3|Community 3]]
- [[_COMMUNITY_Community 4|Community 4]]
- [[_COMMUNITY_Community 5|Community 5]]
- [[_COMMUNITY_Community 6|Community 6]]
- [[_COMMUNITY_Community 7|Community 7]]
- [[_COMMUNITY_Community 8|Community 8]]
- [[_COMMUNITY_Community 9|Community 9]]
- [[_COMMUNITY_Community 10|Community 10]]
- [[_COMMUNITY_Community 11|Community 11]]
- [[_COMMUNITY_Community 12|Community 12]]
- [[_COMMUNITY_Community 13|Community 13]]

## God Nodes (most connected - your core abstractions)
1. `File Map` - 13 edges
2. `Antivirus System — Design Spec` - 13 edges
3. `ScanOrchestrator` - 11 edges
4. `HeuristicAnalyzer` - 9 edges
5. `QuarantineManager` - 9 edges
6. `HashDatabaseTests` - 9 edges
7. `HeuristicAnalyzerTests` - 9 edges
8. `Antivirus — Terminal-Based Malware & Disk Health Scanner` - 9 edges
9. `IQuarantineManager` - 8 edges
10. `ClamAvUpdater` - 8 edges

## Surprising Connections (you probably didn't know these)
- `ScanOrchestrator` --references--> `AntivirusOptions`  [EXTRACTED]
  Engine/ScanOrchestrator.cs → Config/AntivirusOptions.cs
- `ClamAvUpdater` --references--> `AntivirusOptions`  [EXTRACTED]
  signatures/ClamAvUpdater.cs → Config/AntivirusOptions.cs
- `FileScanner` --references--> `ISignatureStore`  [EXTRACTED]
  Engine/FileScanner.cs → signatures/SignatureStore.cs
- `FakeHashDatabase` --implements--> `IHashDatabase`  [EXTRACTED]
  tests/antivirus.Tests/Engine/FileScannerTests.cs → signatures/HashDatabase.cs
- `QuarantineManager` --references--> `AntivirusOptions`  [EXTRACTED]
  Engine/QuarantineManager.cs → Config/AntivirusOptions.cs

## Import Cycles
- None detected.

## Communities (18 total, 1 thin omitted)

### Community 0 - "Community 0"
Cohesion: 0.16
Nodes (13): CancellationToken, DiskHealthReport, FileScanner, IFileScanner, IScanOrchestrator, ScanOrchestrator, Func, HttpClient (+5 more)

### Community 1 - "Community 1"
Cohesion: 0.08
Nodes (12): CompiledRules, FakeYaraEngine, HashSet, IDisposable, IReadOnlyList, NullYaraEngine, HashDatabase, IHashDatabase (+4 more)

### Community 2 - "Community 2"
Cohesion: 0.10
Nodes (7): HashDatabaseTests, HeuristicAnalyzerTests, QuarantineManagerTests, Fact, IEnumerable, SignatureStoreTests, string

### Community 3 - "Community 3"
Cohesion: 0.11
Nodes (16): net9.0, Microsoft.NET.Sdk, dnYara (2.0.0), Microsoft.Extensions.Configuration.Json (9.0.0), Microsoft.Extensions.DependencyInjection (9.0.0), Microsoft.Extensions.Logging (9.0.0), Microsoft.Extensions.Logging.Console (9.0.0), Microsoft.Extensions.Options.ConfigurationExtensions (9.0.0) (+8 more)

### Community 4 - "Community 4"
Cohesion: 0.11
Nodes (7): Command, QuarantineCommand, ReportCommand, ScanCommand, UpdateCommand, ScanProgressRenderer, ThreatTableRenderer

### Community 5 - "Community 5"
Cohesion: 0.15
Nodes (8): BadSectors, DiskCommand, ChkdskRunner, IChkdskRunner, DiskHealthReporter, IDiskHealthReporter, Output, DiskHealthRenderer

### Community 6 - "Community 6"
Cohesion: 0.12
Nodes (16): Antivirus System — Design Spec, Architecture, CLI Commands, Detection Pipeline (per file), Disk Health, Layer 1 — Hash Lookup, Layer 2 — YARA Rules, Layer 3 — Heuristics (+8 more)

### Community 7 - "Community 7"
Cohesion: 0.12
Nodes (15): Antivirus System Implementation Plan, File Map, Summary, Task 10: UI Renderers, Task 11: CLI Commands, Task 12: End-to-End Smoke Test, Task 1: Project Setup — Packages, Config, Models, Task 2: Hash Database (+7 more)

### Community 8 - "Community 8"
Cohesion: 0.12
Nodes (15): Antivirus — Terminal-Based Malware & Disk Health Scanner, Build & Run, Commands, Common false positives, Configuration, `disk` — Check disk health, Project Structure, `quarantine` — Manage quarantined files (+7 more)

### Community 9 - "Community 9"
Cohesion: 0.21
Nodes (4): AntivirusOptions, IQuarantineManager, QuarantineManager, QuarantineEntry

### Community 10 - "Community 10"
Cohesion: 0.29
Nodes (5): ISmartReader, SmartReader, DiskStatus, DriveHealthReport, SmartAttribute

### Community 11 - "Community 11"
Cohesion: 0.31
Nodes (4): byte, HeuristicAnalyzer, IHeuristicAnalyzer, List

### Community 13 - "Community 13"
Cohesion: 0.40
Nodes (3): Architecture, Commands, Project

## Knowledge Gaps
- **58 isolated node(s):** `net9.0`, `Spectre.Console (0.49.1)`, `System.CommandLine (2.0.0-beta4.22272.1)`, `dnYara (2.0.0)`, `Microsoft.Extensions.DependencyInjection (9.0.0)` (+53 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **1 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `ClamAvUpdater` connect `Community 0` to `Community 9`, `Community 2`, `Community 4`?**
  _High betweenness centrality (0.044) - this node is a cross-community bridge._
- **Why does `ScanOrchestrator` connect `Community 0` to `Community 9`, `Community 2`?**
  _High betweenness centrality (0.043) - this node is a cross-community bridge._
- **What connects `net9.0`, `Spectre.Console (0.49.1)`, `System.CommandLine (2.0.0-beta4.22272.1)` to the rest of the system?**
  _58 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Community 1` be split into smaller, more focused modules?**
  _Cohesion score 0.08199643493761141 - nodes in this community are weakly interconnected._
- **Should `Community 2` be split into smaller, more focused modules?**
  _Cohesion score 0.10483870967741936 - nodes in this community are weakly interconnected._
- **Should `Community 3` be split into smaller, more focused modules?**
  _Cohesion score 0.1111111111111111 - nodes in this community are weakly interconnected._
- **Should `Community 4` be split into smaller, more focused modules?**
  _Cohesion score 0.1111111111111111 - nodes in this community are weakly interconnected._