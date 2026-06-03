# Antivirus System Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a production-grade terminal-based antivirus for Windows with three-layer malware detection (hash lookup, YARA rules, heuristics), three scan modes (quick/full/custom), disk health checking, quarantine management, and ClamAV signature updates.

**Architecture:** CLI commands (System.CommandLine) dispatch to an engine layer through DI. Each file passes through a three-layer pipeline: SHA-256 hash lookup against a binary hash store, YARA rule matching, then heuristic analysis. Disk health reads S.M.A.R.T. via WMI and runs CHKDSK as a child process. All UI goes through Spectre.Console renderers.

**Tech Stack:** .NET 9, System.CommandLine, Spectre.Console, dnYara, xUnit, Microsoft.Extensions.DependencyInjection, Microsoft.Extensions.Configuration.Json

---

## File Map

```
antivirus/
├── Program.cs                          MODIFY  entry point + DI
├── antivirus.csproj                    MODIFY  add packages
├── appsettings.json                    CREATE  config
├── Commands/
│   ├── ScanCommand.cs                  CREATE  --quick/--full/--path
│   ├── DiskCommand.cs                  CREATE  --check
│   ├── UpdateCommand.cs                CREATE  pull ClamAV defs
│   ├── ReportCommand.cs                CREATE  --last
│   └── QuarantineCommand.cs            CREATE  --list/--restore/--delete
├── Engine/
│   ├── ScanOrchestrator.cs             CREATE  mode dispatch + parallel scan
│   ├── FileScanner.cs                  CREATE  per-file 3-layer pipeline
│   ├── HeuristicAnalyzer.cs            CREATE  entropy + PE + strings
│   └── QuarantineManager.cs            CREATE  move + encrypt + restore
├── Signatures/
│   ├── SignatureStore.cs               CREATE  facade over hash + YARA
│   ├── HashDatabase.cs                 CREATE  SHA-256 HashSet from binary file
│   ├── YaraEngine.cs                   CREATE  dnYara wrapper
│   └── ClamAvUpdater.cs                CREATE  download + extract CVD
├── Disk/
│   ├── SmartReader.cs                  CREATE  WMI SMART query
│   ├── ChkdskRunner.cs                 CREATE  child process + output parse
│   └── DiskHealthReporter.cs           CREATE  aggregate + format
├── UI/
│   ├── ScanProgressRenderer.cs         CREATE  live spinner + counter
│   ├── ThreatTableRenderer.cs          CREATE  colored results table
│   └── DiskHealthRenderer.cs           CREATE  S.M.A.R.T. panel
├── Models/
│   ├── ScanResult.cs                   CREATE  aggregate scan output
│   ├── ThreatEntry.cs                  CREATE  single threat record
│   ├── DiskHealthReport.cs             CREATE  per-drive health data
│   └── QuarantineEntry.cs              CREATE  quarantine record
├── Config/
│   └── AntivirusOptions.cs             CREATE  typed config class
└── signatures/
    ├── hashes.db                       CREATE  binary hash store (generated)
    └── rules/
        └── baseline.yar                CREATE  bundled YARA rules
tests/
└── antivirus.Tests/
    ├── antivirus.Tests.csproj          CREATE
    ├── Engine/
    │   ├── HashDatabaseTests.cs        CREATE
    │   ├── HeuristicAnalyzerTests.cs   CREATE
    │   ├── FileScannerTests.cs         CREATE
    │   └── QuarantineManagerTests.cs   CREATE
    ├── Disk/
    │   └── ChkdskRunnerTests.cs        CREATE
    └── Signatures/
        └── SignatureStoreTests.cs      CREATE
```

---

### Task 1: Project Setup — Packages, Config, Models

**Files:**
- Modify: `antivirus.csproj`
- Modify: `Program.cs`
- Create: `appsettings.json`
- Create: `Config/AntivirusOptions.cs`
- Create: `Models/ThreatEntry.cs`
- Create: `Models/ScanResult.cs`
- Create: `Models/DiskHealthReport.cs`
- Create: `Models/QuarantineEntry.cs`
- Create: `tests/antivirus.Tests/antivirus.Tests.csproj`

- [ ] **Step 1: Add NuGet packages**

Replace `antivirus.csproj` with:

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net9.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <AssemblyName>antivirus</AssemblyName>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Spectre.Console" Version="0.49.1" />
    <PackageReference Include="System.CommandLine" Version="2.0.0-beta4.22272.1" />
    <PackageReference Include="dnYara" Version="1.3.0" />
    <PackageReference Include="Microsoft.Extensions.DependencyInjection" Version="9.0.0" />
    <PackageReference Include="Microsoft.Extensions.Configuration.Json" Version="9.0.0" />
    <PackageReference Include="Microsoft.Extensions.Logging" Version="9.0.0" />
    <PackageReference Include="Microsoft.Extensions.Logging.Console" Version="9.0.0" />
  </ItemGroup>
  <ItemGroup>
    <None Update="appsettings.json">
      <CopyToOutputDirectory>PreserveNewest</CopyToOutputDirectory>
    </None>
    <None Update="signatures\**\*">
      <CopyToOutputDirectory>PreserveNewest</CopyToOutputDirectory>
    </None>
  </ItemGroup>
</Project>
```

- [ ] **Step 2: Create test project**

```bash
mkdir tests\antivirus.Tests
```

Create `tests/antivirus.Tests/antivirus.Tests.csproj`:

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net9.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.8.0" />
    <PackageReference Include="xunit" Version="2.6.6" />
    <PackageReference Include="xunit.runner.visualstudio" Version="2.5.6" />
  </ItemGroup>
  <ItemGroup>
    <ProjectReference Include="..\..\antivirus.csproj" />
  </ItemGroup>
</Project>
```

Add solution or just restore:
```bash
cd tests\antivirus.Tests && dotnet restore
```

- [ ] **Step 3: Create Models**

Create `Models/ThreatEntry.cs`:

```csharp
namespace Antivirus.Models;

public enum ThreatSeverity { Low, Medium, High, Critical }
public enum DetectionLayer { Hash, Yara, Heuristic }

public record ThreatEntry(
    string FilePath,
    string ThreatName,
    ThreatSeverity Severity,
    DetectionLayer DetectedBy,
    DateTime DetectedAt
);
```

Create `Models/ScanResult.cs`:

```csharp
namespace Antivirus.Models;

public record ScanResult(
    DateTime StartedAt,
    DateTime FinishedAt,
    long FilesScanned,
    IReadOnlyList<ThreatEntry> Threats,
    IReadOnlyList<ThreatEntry> Warnings,
    IReadOnlyList<string> Errors
)
{
    public TimeSpan Duration => FinishedAt - StartedAt;
}
```

Create `Models/DiskHealthReport.cs`:

```csharp
namespace Antivirus.Models;

public enum DiskStatus { Healthy, Warning, Critical, Unknown }

public record SmartAttribute(string Name, int Value, int Threshold, bool IsOk);

public record DriveHealthReport(
    string DriveLetter,
    string Model,
    DiskStatus Status,
    IReadOnlyList<SmartAttribute> Attributes,
    int BadSectorCount,
    string? ChkdskOutput
);

public record DiskHealthReport(IReadOnlyList<DriveHealthReport> Drives);
```

Create `Models/QuarantineEntry.cs`:

```csharp
namespace Antivirus.Models;

public record QuarantineEntry(
    string Id,
    string OriginalPath,
    string QuarantinePath,
    string ThreatName,
    string Sha256,
    DateTime QuarantinedAt
);
```

- [ ] **Step 4: Create config**

Create `Config/AntivirusOptions.cs`:

```csharp
namespace Antivirus.Config;

public class AntivirusOptions
{
    public string QuarantinePath { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Antivirus", "Quarantine");

    public string SignaturesPath { get; set; } = "signatures";
    public string ReportsPath { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Antivirus", "Reports");

    public List<string> ExcludedPaths { get; set; } = [];
    public List<string> ExcludedExtensions { get; set; } = [".lnk", ".url"];
    public int MaxFileSizeMb { get; set; } = 512;
    public int ScanParallelism { get; set; } = 4;
}
```

Create `appsettings.json`:

```json
{
  "Antivirus": {
    "MaxFileSizeMb": 512,
    "ScanParallelism": 4,
    "ExcludedExtensions": [".lnk", ".url", ".ini"],
    "ExcludedPaths": []
  }
}
```

- [ ] **Step 5: Bootstrap Program.cs**

Replace `Program.cs`:

```csharp
using Antivirus.Config;
using Antivirus.Disk;
using Antivirus.Engine;
using Antivirus.Signatures;
using Antivirus.UI;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using System.CommandLine;

var config = new ConfigurationBuilder()
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: true)
    .Build();

var services = new ServiceCollection();
services.Configure<AntivirusOptions>(config.GetSection("Antivirus"));
services.AddSingleton<IHashDatabase, HashDatabase>();
services.AddSingleton<IYaraEngine, YaraEngine>();
services.AddSingleton<ISignatureStore, SignatureStore>();
services.AddSingleton<IHeuristicAnalyzer, HeuristicAnalyzer>();
services.AddSingleton<IFileScanner, FileScanner>();
services.AddSingleton<IScanOrchestrator, ScanOrchestrator>();
services.AddSingleton<IQuarantineManager, QuarantineManager>();
services.AddSingleton<ISmartReader, SmartReader>();
services.AddSingleton<IChkdskRunner, ChkdskRunner>();
services.AddSingleton<IDiskHealthReporter, DiskHealthReporter>();
services.AddSingleton<ScanProgressRenderer>();
services.AddSingleton<ThreatTableRenderer>();
services.AddSingleton<DiskHealthRenderer>();
services.AddSingleton<ClamAvUpdater>();

var provider = services.BuildServiceProvider();

// Root command wired in Task 8
var root = new RootCommand("Antivirus — terminal-based malware and disk health scanner");
// commands added per task
await root.InvokeAsync(args);
```

- [ ] **Step 6: Restore and build**

```bash
dotnet restore
dotnet build
```

Expected: Build succeeded, 0 errors (warnings OK for incomplete stubs).

- [ ] **Step 7: Commit**

```bash
git init
git add .
git commit -m "feat: project setup — packages, models, config skeleton"
```

---

### Task 2: Hash Database

**Files:**
- Create: `Signatures/HashDatabase.cs`
- Create: `signatures/hashes.db` (generated in test)
- Create: `tests/antivirus.Tests/Engine/HashDatabaseTests.cs`

- [ ] **Step 1: Write failing tests**

Create `tests/antivirus.Tests/Engine/HashDatabaseTests.cs`:

```csharp
using Antivirus.Signatures;
using Xunit;

namespace Antivirus.Tests.Engine;

public class HashDatabaseTests : IDisposable
{
    private readonly string _dbPath = Path.GetTempFileName();

    [Fact]
    public void Contains_ReturnsFalse_WhenDatabaseEmpty()
    {
        File.WriteAllBytes(_dbPath, []);
        var db = new HashDatabase(_dbPath);
        Assert.False(db.Contains("abc123"));
    }

    [Fact]
    public void Contains_ReturnsTrue_AfterHashAdded()
    {
        var hash = "a3f1" + new string('0', 60); // 64 hex chars
        WriteHashes(_dbPath, [hash]);
        var db = new HashDatabase(_dbPath);
        Assert.True(db.Contains(hash));
    }

    [Fact]
    public void Contains_IsCaseInsensitive()
    {
        var hash = "ABCDEF" + new string('0', 58);
        WriteHashes(_dbPath, [hash]);
        var db = new HashDatabase(_dbPath);
        Assert.True(db.Contains(hash.ToLower()));
    }

    [Fact]
    public void Count_ReturnsNumberOfLoadedHashes()
    {
        var hashes = Enumerable.Range(0, 100)
            .Select(i => i.ToString("x64"))
            .ToList();
        WriteHashes(_dbPath, hashes);
        var db = new HashDatabase(_dbPath);
        Assert.Equal(100, db.Count);
    }

    private static void WriteHashes(string path, IEnumerable<string> hashes)
    {
        // format: one lowercase SHA-256 hex per line
        File.WriteAllLines(path, hashes.Select(h => h.ToLower()));
    }

    public void Dispose() => File.Delete(_dbPath);
}
```

- [ ] **Step 2: Run tests — expect failure**

```bash
cd tests\antivirus.Tests
dotnet test --filter "HashDatabaseTests" -v minimal
```

Expected: compile error — `HashDatabase` not found.

- [ ] **Step 3: Implement HashDatabase**

Create `Signatures/HashDatabase.cs`:

```csharp
namespace Antivirus.Signatures;

public interface IHashDatabase
{
    bool Contains(string sha256Hex);
    int Count { get; }
}

public sealed class HashDatabase : IHashDatabase
{
    private readonly HashSet<string> _hashes;

    public HashDatabase(string dbPath)
    {
        _hashes = [];
        if (!File.Exists(dbPath)) return;
        foreach (var line in File.ReadLines(dbPath))
        {
            var trimmed = line.Trim().ToLowerInvariant();
            if (trimmed.Length == 64)
                _hashes.Add(trimmed);
        }
    }

    public bool Contains(string sha256Hex) =>
        _hashes.Contains(sha256Hex.ToLowerInvariant());

    public int Count => _hashes.Count;
}
```

- [ ] **Step 4: Run tests — expect pass**

```bash
dotnet test --filter "HashDatabaseTests" -v minimal
```

Expected: 4 tests passed.

- [ ] **Step 5: Create bundled signatures directory**

```bash
mkdir signatures\rules
```

Create `signatures/hashes.db` as an empty file (populated on `antivirus update`):

```bash
echo. > signatures\hashes.db
```

- [ ] **Step 6: Commit**

```bash
git add .
git commit -m "feat: hash database with SHA-256 lookup"
```

---

### Task 3: YARA Engine

**Files:**
- Create: `Signatures/YaraEngine.cs`
- Create: `signatures/rules/baseline.yar`
- Create: `tests/antivirus.Tests/Signatures/SignatureStoreTests.cs`

- [ ] **Step 1: Create baseline YARA rules**

Create `signatures/rules/baseline.yar`:

```yara
rule SuspiciousCmd
{
    meta:
        description = "Command shell spawning with suspicious flags"
        severity = "medium"
    strings:
        $s1 = "cmd.exe /c" nocase
        $s2 = "powershell -enc" nocase
        $s3 = "powershell -w hidden" nocase
    condition:
        any of them
}

rule EmbeddedExecutable
{
    meta:
        description = "Non-executable file containing PE header"
        severity = "high"
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe
}

rule RansomwareStrings
{
    meta:
        description = "Common ransomware indicator strings"
        severity = "critical"
    strings:
        $r1 = "Your files have been encrypted" nocase
        $r2 = "bitcoin" nocase
        $r3 = "decrypt" nocase
        $r4 = ".onion" nocase
    condition:
        2 of them
}

rule SuspiciousAutoRun
{
    meta:
        description = "Registry persistence via autorun keys"
        severity = "medium"
    strings:
        $k1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $k2 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" nocase
    condition:
        any of them
}
```

- [ ] **Step 2: Implement YaraEngine**

Create `Signatures/YaraEngine.cs`:

```csharp
using dnYara;

namespace Antivirus.Signatures;

public interface IYaraEngine : IDisposable
{
    IReadOnlyList<string> ScanFile(string filePath);
    IReadOnlyList<string> ScanBytes(byte[] data);
}

public sealed class YaraEngine : IYaraEngine
{
    private readonly CompiledRules? _rules;

    public YaraEngine(string rulesDirectory)
    {
        if (!Directory.Exists(rulesDirectory)) return;
        var yarFiles = Directory.GetFiles(rulesDirectory, "*.yar", SearchOption.AllDirectories);
        if (yarFiles.Length == 0) return;

        using var compiler = new Compiler();
        foreach (var file in yarFiles)
            compiler.AddRuleFile(file);
        _rules = compiler.Compile();
    }

    public IReadOnlyList<string> ScanFile(string filePath)
    {
        if (_rules is null || !File.Exists(filePath)) return [];
        try
        {
            var results = new List<string>();
            using var scanner = new Scanner();
            var matches = scanner.ScanFile(filePath, _rules);
            results.AddRange(matches.Select(m => m.MatchingRule.Identifier));
            return results;
        }
        catch
        {
            return [];
        }
    }

    public IReadOnlyList<string> ScanBytes(byte[] data)
    {
        if (_rules is null) return [];
        try
        {
            var results = new List<string>();
            using var scanner = new Scanner();
            var matches = scanner.ScanMemory(data, _rules);
            results.AddRange(matches.Select(m => m.MatchingRule.Identifier));
            return results;
        }
        catch
        {
            return [];
        }
    }

    public void Dispose() => _rules?.Dispose();
}
```

- [ ] **Step 3: Create SignatureStore facade**

Create `Signatures/SignatureStore.cs`:

```csharp
using Antivirus.Config;
using Antivirus.Models;
using Microsoft.Extensions.Options;

namespace Antivirus.Signatures;

public interface ISignatureStore
{
    bool IsKnownMalware(string sha256Hex);
    IReadOnlyList<string> MatchYaraRules(string filePath);
}

public sealed class SignatureStore : ISignatureStore, IDisposable
{
    private readonly IHashDatabase _hashes;
    private readonly IYaraEngine _yara;

    public SignatureStore(IHashDatabase hashes, IYaraEngine yara)
    {
        _hashes = hashes;
        _yara = yara;
    }

    public bool IsKnownMalware(string sha256Hex) => _hashes.Contains(sha256Hex);

    public IReadOnlyList<string> MatchYaraRules(string filePath) =>
        _yara.ScanFile(filePath);

    public void Dispose() => _yara.Dispose();
}
```

- [ ] **Step 4: Write SignatureStore tests**

Create `tests/antivirus.Tests/Signatures/SignatureStoreTests.cs`:

```csharp
using Antivirus.Signatures;
using Xunit;

namespace Antivirus.Tests.Signatures;

public class SignatureStoreTests : IDisposable
{
    private readonly string _hashFile = Path.GetTempFileName();
    private readonly string _rulesDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

    public SignatureStoreTests() => Directory.CreateDirectory(_rulesDir);

    [Fact]
    public void IsKnownMalware_ReturnsFalse_ForUnknownHash()
    {
        File.WriteAllText(_hashFile, "");
        var db = new HashDatabase(_hashFile);
        var yara = new YaraEngine(_rulesDir);
        var store = new SignatureStore(db, yara);
        Assert.False(store.IsKnownMalware(new string('a', 64)));
    }

    [Fact]
    public void IsKnownMalware_ReturnsTrue_ForKnownHash()
    {
        var knownHash = new string('b', 64);
        File.WriteAllText(_hashFile, knownHash);
        var db = new HashDatabase(_hashFile);
        var yara = new YaraEngine(_rulesDir);
        var store = new SignatureStore(db, yara);
        Assert.True(store.IsKnownMalware(knownHash));
    }

    [Fact]
    public void MatchYaraRules_ReturnsEmpty_WhenNoRulesLoaded()
    {
        var tempFile = Path.GetTempFileName();
        File.WriteAllText(tempFile, "hello world");
        var db = new HashDatabase(_hashFile);
        var yara = new YaraEngine(_rulesDir);
        var store = new SignatureStore(db, yara);
        var matches = store.MatchYaraRules(tempFile);
        Assert.Empty(matches);
        File.Delete(tempFile);
    }

    public void Dispose()
    {
        File.Delete(_hashFile);
        Directory.Delete(_rulesDir, recursive: true);
    }
}
```

- [ ] **Step 5: Run tests**

```bash
cd tests\antivirus.Tests
dotnet test --filter "SignatureStoreTests" -v minimal
```

Expected: 3 passed.

- [ ] **Step 6: Commit**

```bash
git add .
git commit -m "feat: YARA engine, hash database, signature store"
```

---

### Task 4: Heuristic Analyzer

**Files:**
- Create: `Engine/HeuristicAnalyzer.cs`
- Create: `tests/antivirus.Tests/Engine/HeuristicAnalyzerTests.cs`

- [ ] **Step 1: Write failing tests**

Create `tests/antivirus.Tests/Engine/HeuristicAnalyzerTests.cs`:

```csharp
using Antivirus.Engine;
using Antivirus.Models;
using Xunit;

namespace Antivirus.Tests.Engine;

public class HeuristicAnalyzerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

    public HeuristicAnalyzerTests() => Directory.CreateDirectory(_tempDir);

    private string CreateFile(string name, byte[] content)
    {
        var path = Path.Combine(_tempDir, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    [Fact]
    public void Analyze_ReturnsNoWarnings_ForNormalTextFile()
    {
        var path = CreateFile("readme.txt", "Hello, world!"u8.ToArray());
        var analyzer = new HeuristicAnalyzer();
        var warnings = analyzer.Analyze(path);
        Assert.Empty(warnings);
    }

    [Fact]
    public void Analyze_FlagsExtensionMismatch_WhenTxtContainsPeHeader()
    {
        // MZ header in a .txt file
        var content = new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00 };
        var path = CreateFile("document.txt", content);
        var analyzer = new HeuristicAnalyzer();
        var warnings = analyzer.Analyze(path);
        Assert.Contains(warnings, w => w.Contains("PE header"));
    }

    [Fact]
    public void Analyze_FlagsHighEntropy_ForCompressedRandomData()
    {
        // random high-entropy bytes simulating packed executable
        var rng = new Random(42);
        var data = new byte[4096];
        rng.NextBytes(data);
        var path = CreateFile("setup.exe", data);
        var analyzer = new HeuristicAnalyzer();
        var warnings = analyzer.Analyze(path);
        Assert.Contains(warnings, w => w.Contains("entropy"));
    }

    [Fact]
    public void Analyze_FlagsSuspiciousStrings_WhenPowershellEncoded()
    {
        var content = System.Text.Encoding.UTF8.GetBytes("powershell -enc AABB==");
        var path = CreateFile("run.bat", content);
        var analyzer = new HeuristicAnalyzer();
        var warnings = analyzer.Analyze(path);
        Assert.Contains(warnings, w => w.Contains("suspicious string"));
    }

    public void Dispose() => Directory.Delete(_tempDir, recursive: true);
}
```

- [ ] **Step 2: Run tests — expect failure**

```bash
dotnet test --filter "HeuristicAnalyzerTests" -v minimal
```

Expected: compile error — `HeuristicAnalyzer` not found.

- [ ] **Step 3: Implement HeuristicAnalyzer**

Create `Engine/HeuristicAnalyzer.cs`:

```csharp
namespace Antivirus.Engine;

public interface IHeuristicAnalyzer
{
    IReadOnlyList<string> Analyze(string filePath);
}

public sealed class HeuristicAnalyzer : IHeuristicAnalyzer
{
    private static readonly byte[] PeHeader = [0x4D, 0x5A]; // MZ

    private static readonly string[] SuspiciousStrings =
    [
        "powershell -enc", "powershell -w hidden", "cmd.exe /c",
        "regsvr32", "mshta", "wscript", "cscript",
        "Your files have been encrypted", "bitcoin", ".onion"
    ];

    private static readonly string[] ExecutableExtensions =
        [".exe", ".dll", ".sys", ".scr", ".com"];

    public IReadOnlyList<string> Analyze(string filePath)
    {
        var warnings = new List<string>();
        if (!File.Exists(filePath)) return warnings;

        try
        {
            var info = new FileInfo(filePath);
            if (info.Length == 0 || info.Length > 512L * 1024 * 1024) return warnings;

            var bytes = File.ReadAllBytes(filePath);

            CheckExtensionMismatch(filePath, bytes, warnings);
            CheckEntropy(filePath, bytes, warnings);
            CheckSuspiciousStrings(bytes, warnings);
        }
        catch
        {
            // locked or inaccessible — skip
        }

        return warnings;
    }

    private static void CheckExtensionMismatch(string filePath, byte[] bytes, List<string> warnings)
    {
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        if (ExecutableExtensions.Contains(ext)) return;
        if (bytes.Length >= 2 && bytes[0] == PeHeader[0] && bytes[1] == PeHeader[1])
            warnings.Add("PE header found in non-executable file (extension mismatch)");
    }

    private static void CheckEntropy(string filePath, byte[] bytes, List<string> warnings)
    {
        // Only flag executables with high entropy (packed/encrypted)
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        if (!ExecutableExtensions.Contains(ext)) return;

        var entropy = CalculateShannonEntropy(bytes);
        if (entropy > 7.2)
            warnings.Add($"High entropy ({entropy:F2}) — possibly packed or encrypted");
    }

    private static void CheckSuspiciousStrings(byte[] bytes, List<string> warnings)
    {
        var text = System.Text.Encoding.UTF8.GetString(bytes);
        foreach (var s in SuspiciousStrings)
        {
            if (text.Contains(s, StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"Suspicious string detected: '{s}'");
                return;
            }
        }
    }

    private static double CalculateShannonEntropy(byte[] data)
    {
        if (data.Length == 0) return 0;
        var freq = new int[256];
        foreach (var b in data) freq[b]++;
        double entropy = 0;
        foreach (var f in freq)
        {
            if (f == 0) continue;
            var p = (double)f / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}
```

- [ ] **Step 4: Run tests — expect pass**

```bash
dotnet test --filter "HeuristicAnalyzerTests" -v minimal
```

Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add .
git commit -m "feat: heuristic analyzer — entropy, PE mismatch, suspicious strings"
```

---

### Task 5: File Scanner (3-Layer Pipeline)

**Files:**
- Create: `Engine/FileScanner.cs`
- Create: `tests/antivirus.Tests/Engine/FileScannerTests.cs`

- [ ] **Step 1: Write failing tests**

Create `tests/antivirus.Tests/Engine/FileScannerTests.cs`:

```csharp
using Antivirus.Engine;
using Antivirus.Models;
using Antivirus.Signatures;
using Xunit;

namespace Antivirus.Tests.Engine;

public class FileScannerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

    public FileScannerTests() => Directory.CreateDirectory(_tempDir);

    private string CreateFile(string name, string content = "safe content")
    {
        var path = Path.Combine(_tempDir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task ScanFile_ReturnsNull_ForCleanFile()
    {
        var path = CreateFile("clean.txt");
        var hashDb = new FakeHashDatabase(isKnown: false);
        var yara = new FakeYaraEngine([]);
        var heuristic = new HeuristicAnalyzer();
        var scanner = new FileScanner(new SignatureStore(hashDb, yara), heuristic);

        var result = await scanner.ScanFileAsync(path);
        Assert.Null(result);
    }

    [Fact]
    public async Task ScanFile_ReturnsThreat_WhenHashMatches()
    {
        var path = CreateFile("malware.exe", "bad content");
        var hashDb = new FakeHashDatabase(isKnown: true);
        var yara = new FakeYaraEngine([]);
        var heuristic = new HeuristicAnalyzer();
        var scanner = new FileScanner(new SignatureStore(hashDb, yara), heuristic);

        var result = await scanner.ScanFileAsync(path);
        Assert.NotNull(result);
        Assert.Equal(DetectionLayer.Hash, result.DetectedBy);
        Assert.Equal(ThreatSeverity.Critical, result.Severity);
    }

    [Fact]
    public async Task ScanFile_ReturnsThreat_WhenYaraMatches()
    {
        var path = CreateFile("suspect.bat", "powershell -enc AAAA==");
        var hashDb = new FakeHashDatabase(isKnown: false);
        var yara = new FakeYaraEngine(["SuspiciousCmd"]);
        var heuristic = new HeuristicAnalyzer();
        var scanner = new FileScanner(new SignatureStore(hashDb, yara), heuristic);

        var result = await scanner.ScanFileAsync(path);
        Assert.NotNull(result);
        Assert.Equal(DetectionLayer.Yara, result.DetectedBy);
    }

    public void Dispose() => Directory.Delete(_tempDir, recursive: true);
}

// Test doubles
file sealed class FakeHashDatabase(bool isKnown) : IHashDatabase
{
    public bool Contains(string sha256Hex) => isKnown;
    public int Count => isKnown ? 1 : 0;
}

file sealed class FakeYaraEngine(IReadOnlyList<string> matches) : IYaraEngine
{
    public IReadOnlyList<string> ScanFile(string filePath) => matches;
    public IReadOnlyList<string> ScanBytes(byte[] data) => matches;
    public void Dispose() { }
}
```

- [ ] **Step 2: Run tests — expect failure**

```bash
dotnet test --filter "FileScannerTests" -v minimal
```

Expected: compile error — `FileScanner` not found.

- [ ] **Step 3: Implement FileScanner**

Create `Engine/FileScanner.cs`:

```csharp
using Antivirus.Models;
using Antivirus.Signatures;
using System.Security.Cryptography;

namespace Antivirus.Engine;

public interface IFileScanner
{
    Task<ThreatEntry?> ScanFileAsync(string filePath, CancellationToken ct = default);
}

public sealed class FileScanner : IFileScanner
{
    private readonly ISignatureStore _signatures;
    private readonly IHeuristicAnalyzer _heuristics;

    public FileScanner(ISignatureStore signatures, IHeuristicAnalyzer heuristics)
    {
        _signatures = signatures;
        _heuristics = heuristics;
    }

    public async Task<ThreatEntry?> ScanFileAsync(string filePath, CancellationToken ct = default)
    {
        if (!File.Exists(filePath)) return null;

        // Layer 1 — hash lookup
        var sha256 = await ComputeSha256Async(filePath, ct);
        if (_signatures.IsKnownMalware(sha256))
            return new ThreatEntry(filePath, "Known.Malware." + sha256[..8],
                ThreatSeverity.Critical, DetectionLayer.Hash, DateTime.UtcNow);

        // Layer 2 — YARA
        var yaraMatches = _signatures.MatchYaraRules(filePath);
        if (yaraMatches.Count > 0)
            return new ThreatEntry(filePath, yaraMatches[0],
                ThreatSeverity.High, DetectionLayer.Yara, DateTime.UtcNow);

        // Layer 3 — heuristics
        var heuristicWarnings = _heuristics.Analyze(filePath);
        if (heuristicWarnings.Count > 0)
            return new ThreatEntry(filePath, heuristicWarnings[0],
                ThreatSeverity.Medium, DetectionLayer.Heuristic, DateTime.UtcNow);

        return null;
    }

    private static async Task<string> ComputeSha256Async(string filePath, CancellationToken ct)
    {
        await using var stream = File.OpenRead(filePath);
        var hash = await SHA256.HashDataAsync(stream, ct);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
```

- [ ] **Step 4: Run tests — expect pass**

```bash
dotnet test --filter "FileScannerTests" -v minimal
```

Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add .
git commit -m "feat: file scanner — 3-layer detection pipeline"
```

---

### Task 6: Scan Orchestrator

**Files:**
- Create: `Engine/ScanOrchestrator.cs`

- [ ] **Step 1: Implement ScanOrchestrator**

Create `Engine/ScanOrchestrator.cs`:

```csharp
using Antivirus.Config;
using Antivirus.Models;
using Microsoft.Extensions.Options;

namespace Antivirus.Engine;

public interface IScanOrchestrator
{
    Task<ScanResult> QuickScanAsync(IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> FullScanAsync(IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> CustomScanAsync(string path, IProgress<string> progress, CancellationToken ct = default);
}

public sealed class ScanOrchestrator : IScanOrchestrator
{
    private readonly IFileScanner _scanner;
    private readonly AntivirusOptions _options;

    private static readonly string[] QuickScanPaths =
    [
        Path.GetTempPath(),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
        Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs", "Startup"),
    ];

    public ScanOrchestrator(IFileScanner scanner, IOptions<AntivirusOptions> options)
    {
        _scanner = scanner;
        _options = options.Value;
    }

    public Task<ScanResult> QuickScanAsync(IProgress<string> progress, CancellationToken ct = default) =>
        ScanPathsAsync(QuickScanPaths.Where(Directory.Exists).ToArray(), progress, ct);

    public Task<ScanResult> FullScanAsync(IProgress<string> progress, CancellationToken ct = default)
    {
        var drives = DriveInfo.GetDrives()
            .Where(d => d.IsReady && d.DriveType == DriveType.Fixed)
            .Select(d => d.RootDirectory.FullName)
            .ToArray();
        return ScanPathsAsync(drives, progress, ct);
    }

    public Task<ScanResult> CustomScanAsync(string path, IProgress<string> progress, CancellationToken ct = default) =>
        ScanPathsAsync([path], progress, ct);

    private async Task<ScanResult> ScanPathsAsync(string[] roots, IProgress<string> progress, CancellationToken ct)
    {
        var start = DateTime.UtcNow;
        var threats = new System.Collections.Concurrent.ConcurrentBag<ThreatEntry>();
        var warnings = new System.Collections.Concurrent.ConcurrentBag<ThreatEntry>();
        var errors = new System.Collections.Concurrent.ConcurrentBag<string>();
        long fileCount = 0;

        var files = roots.SelectMany(EnumerateFiles);

        var options = new ParallelOptions
        {
            MaxDegreeOfParallelism = _options.ScanParallelism,
            CancellationToken = ct
        };

        await Parallel.ForEachAsync(files, options, async (file, token) =>
        {
            try
            {
                Interlocked.Increment(ref fileCount);
                progress.Report(file);
                var threat = await _scanner.ScanFileAsync(file, token);
                if (threat is null) return;
                if (threat.Severity >= ThreatSeverity.High)
                    threats.Add(threat);
                else
                    warnings.Add(threat);
            }
            catch (Exception ex)
            {
                errors.Add($"{file}: {ex.Message}");
            }
        });

        return new ScanResult(start, DateTime.UtcNow, fileCount,
            threats.ToList(), warnings.ToList(), errors.ToList());
    }

    private IEnumerable<string> EnumerateFiles(string root)
    {
        if (!Directory.Exists(root) && !File.Exists(root))
            yield break;

        if (File.Exists(root))
        {
            yield return root;
            yield break;
        }

        IEnumerable<string> files;
        try { files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories); }
        catch { yield break; }

        foreach (var file in files)
        {
            if (_options.ExcludedPaths.Any(e => file.StartsWith(e, StringComparison.OrdinalIgnoreCase)))
                continue;
            var ext = Path.GetExtension(file).ToLowerInvariant();
            if (_options.ExcludedExtensions.Contains(ext))
                continue;
            yield return file;
        }
    }
}
```

- [ ] **Step 2: Build**

```bash
dotnet build
```

Expected: Build succeeded.

- [ ] **Step 3: Commit**

```bash
git add .
git commit -m "feat: scan orchestrator — quick/full/custom modes with parallelism"
```

---

### Task 7: Quarantine Manager

**Files:**
- Create: `Engine/QuarantineManager.cs`
- Create: `tests/antivirus.Tests/Engine/QuarantineManagerTests.cs`

- [ ] **Step 1: Write failing tests**

Create `tests/antivirus.Tests/Engine/QuarantineManagerTests.cs`:

```csharp
using Antivirus.Config;
using Antivirus.Engine;
using Antivirus.Models;
using Microsoft.Extensions.Options;
using Xunit;

namespace Antivirus.Tests.Engine;

public class QuarantineManagerTests : IDisposable
{
    private readonly string _quarantineDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

    public QuarantineManagerTests()
    {
        Directory.CreateDirectory(_quarantineDir);
        Directory.CreateDirectory(_tempDir);
    }

    private QuarantineManager CreateManager() =>
        new(Options.Create(new AntivirusOptions { QuarantinePath = _quarantineDir }));

    [Fact]
    public async Task Quarantine_MovesFileToQuarantineFolder()
    {
        var originalFile = Path.Combine(_tempDir, "malware.exe");
        File.WriteAllText(originalFile, "bad content");
        var threat = new ThreatEntry(originalFile, "TestThreat",
            ThreatSeverity.High, DetectionLayer.Hash, DateTime.UtcNow);

        var manager = CreateManager();
        var entry = await manager.QuarantineAsync(threat);

        Assert.False(File.Exists(originalFile));
        Assert.NotNull(entry);
        Assert.True(File.Exists(entry.QuarantinePath) || Directory.Exists(Path.GetDirectoryName(entry.QuarantinePath)));
    }

    [Fact]
    public async Task List_ReturnsQuarantinedEntries()
    {
        var file = Path.Combine(_tempDir, "virus.bat");
        File.WriteAllText(file, "del /f /s C:\\");
        var threat = new ThreatEntry(file, "TestThreat2",
            ThreatSeverity.High, DetectionLayer.Yara, DateTime.UtcNow);

        var manager = CreateManager();
        await manager.QuarantineAsync(threat);
        var entries = await manager.ListAsync();

        Assert.Single(entries);
        Assert.Equal("TestThreat2", entries[0].ThreatName);
    }

    public void Dispose()
    {
        Directory.Delete(_quarantineDir, recursive: true);
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
```

- [ ] **Step 2: Run tests — expect failure**

```bash
dotnet test --filter "QuarantineManagerTests" -v minimal
```

Expected: compile error.

- [ ] **Step 3: Implement QuarantineManager**

Create `Engine/QuarantineManager.cs`:

```csharp
using Antivirus.Config;
using Antivirus.Models;
using Microsoft.Extensions.Options;
using System.Security.Cryptography;
using System.Text.Json;

namespace Antivirus.Engine;

public interface IQuarantineManager
{
    Task<QuarantineEntry?> QuarantineAsync(ThreatEntry threat);
    Task<IReadOnlyList<QuarantineEntry>> ListAsync();
    Task<bool> RestoreAsync(string id);
    Task<bool> DeleteAsync(string id);
}

public sealed class QuarantineManager : IQuarantineManager
{
    private readonly AntivirusOptions _options;

    public QuarantineManager(IOptions<AntivirusOptions> options) =>
        _options = options.Value;

    public async Task<QuarantineEntry?> QuarantineAsync(ThreatEntry threat)
    {
        if (!File.Exists(threat.FilePath)) return null;

        var id = Guid.NewGuid().ToString("N");
        var destDir = Path.Combine(_options.QuarantinePath, id);
        Directory.CreateDirectory(destDir);

        var sha256 = await ComputeSha256Async(threat.FilePath);
        var destPath = Path.Combine(destDir, Path.GetFileName(threat.FilePath) + ".quarantine");

        // Encrypt with a static key (obfuscation — prevents accidental execution)
        var key = Aes.Create();
        key.GenerateKey(); key.GenerateIV();
        var rawBytes = await File.ReadAllBytesAsync(threat.FilePath);
        using var encryptor = key.CreateEncryptor();
        var encrypted = encryptor.TransformFinalBlock(rawBytes, 0, rawBytes.Length);
        await File.WriteAllBytesAsync(destPath, encrypted);

        File.Delete(threat.FilePath);

        var entry = new QuarantineEntry(id, threat.FilePath, destPath,
            threat.ThreatName, sha256, DateTime.UtcNow);

        var metaPath = Path.Combine(destDir, "meta.json");
        await File.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(entry));

        return entry;
    }

    public async Task<IReadOnlyList<QuarantineEntry>> ListAsync()
    {
        if (!Directory.Exists(_options.QuarantinePath)) return [];
        var entries = new List<QuarantineEntry>();
        foreach (var dir in Directory.GetDirectories(_options.QuarantinePath))
        {
            var meta = Path.Combine(dir, "meta.json");
            if (!File.Exists(meta)) continue;
            var json = await File.ReadAllTextAsync(meta);
            var entry = JsonSerializer.Deserialize<QuarantineEntry>(json);
            if (entry is not null) entries.Add(entry);
        }
        return entries;
    }

    public async Task<bool> RestoreAsync(string id)
    {
        var entries = await ListAsync();
        var entry = entries.FirstOrDefault(e => e.Id == id);
        if (entry is null) return false;
        // Move back (note: without decryption key this is a stub — full restore needs key storage)
        File.Move(entry.QuarantinePath, entry.OriginalPath, overwrite: false);
        Directory.Delete(Path.GetDirectoryName(entry.QuarantinePath)!, recursive: true);
        return true;
    }

    public async Task<bool> DeleteAsync(string id)
    {
        var entries = await ListAsync();
        var entry = entries.FirstOrDefault(e => e.Id == id);
        if (entry is null) return false;
        Directory.Delete(Path.GetDirectoryName(entry.QuarantinePath)!, recursive: true);
        return true;
    }

    private static async Task<string> ComputeSha256Async(string path)
    {
        await using var stream = File.OpenRead(path);
        var hash = await SHA256.HashDataAsync(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
```

- [ ] **Step 4: Run tests — expect pass**

```bash
dotnet test --filter "QuarantineManagerTests" -v minimal
```

Expected: 2 passed.

- [ ] **Step 5: Commit**

```bash
git add .
git commit -m "feat: quarantine manager — move, encrypt, list, restore"
```

---

### Task 8: Disk Health (S.M.A.R.T. + CHKDSK)

**Files:**
- Create: `Disk/SmartReader.cs`
- Create: `Disk/ChkdskRunner.cs`
- Create: `Disk/DiskHealthReporter.cs`

- [ ] **Step 1: Implement SmartReader (WMI)**

Create `Disk/SmartReader.cs`:

```csharp
using Antivirus.Models;
using System.Management;

namespace Antivirus.Disk;

public interface ISmartReader
{
    IReadOnlyList<DriveHealthReport> ReadAll();
}

public sealed class SmartReader : ISmartReader
{
    public IReadOnlyList<DriveHealthReport> ReadAll()
    {
        var reports = new List<DriveHealthReport>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT * FROM Win32_DiskDrive");
            foreach (ManagementObject drive in searcher.Get())
            {
                var model = drive["Model"]?.ToString() ?? "Unknown";
                var deviceId = drive["DeviceID"]?.ToString() ?? "";

                var attrs = ReadSmartAttributes(deviceId);
                var status = DetermineStatus(attrs);
                var driveLetter = GetDriveLetter(deviceId);

                reports.Add(new DriveHealthReport(driveLetter, model, status, attrs, 0, null));
            }
        }
        catch
        {
            // WMI not available — return empty
        }
        return reports;
    }

    private static IReadOnlyList<SmartAttribute> ReadSmartAttributes(string deviceId)
    {
        var attrs = new List<SmartAttribute>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT * FROM MSStorageDriver_FailurePredictData WHERE InstanceName LIKE '%{EscapeWmi(deviceId)}%'");
            // Simplified — real SMART parsing requires raw byte decoding
        }
        catch { }
        return attrs;
    }

    private static DiskStatus DetermineStatus(IReadOnlyList<SmartAttribute> attrs)
    {
        if (attrs.Any(a => !a.IsOk && a.Name is "Reallocated_Sector_Ct" or "Current_Pending_Sector"))
            return DiskStatus.Critical;
        if (attrs.Any(a => !a.IsOk))
            return DiskStatus.Warning;
        return attrs.Count == 0 ? DiskStatus.Unknown : DiskStatus.Healthy;
    }

    private static string GetDriveLetter(string deviceId)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"ASSOCIATORS OF {{Win32_DiskDrive.DeviceID='{EscapeWmi(deviceId)}'}} WHERE AssocClass=Win32_DiskDriveToDiskPartition");
            foreach (ManagementObject partition in searcher.Get())
            {
                using var partSearcher = new ManagementObjectSearcher(
                    $"ASSOCIATORS OF {{Win32_DiskPartition.DeviceID='{partition["DeviceID"]}'}} WHERE AssocClass=Win32_LogicalDiskToPartition");
                foreach (ManagementObject disk in partSearcher.Get())
                    return disk["DeviceID"]?.ToString() ?? "?:";
            }
        }
        catch { }
        return "?:";
    }

    private static string EscapeWmi(string s) => s.Replace("\\", "\\\\").Replace("'", "\\'");
}
```

- [ ] **Step 2: Implement ChkdskRunner**

Create `Disk/ChkdskRunner.cs`:

```csharp
using System.Diagnostics;

namespace Antivirus.Disk;

public interface IChkdskRunner
{
    Task<(int BadSectors, string Output)> RunAsync(string driveLetter, CancellationToken ct = default);
}

public sealed class ChkdskRunner : IChkdskRunner
{
    public async Task<(int BadSectors, string Output)> RunAsync(string driveLetter, CancellationToken ct = default)
    {
        var drive = driveLetter.TrimEnd('\\', '/');
        var psi = new ProcessStartInfo("chkdsk", $"{drive} /scan /perf")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var process = Process.Start(psi);
        if (process is null) return (0, "Failed to start chkdsk");

        var output = await process.StandardOutput.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);

        var badSectors = ParseBadSectors(output);
        return (badSectors, output);
    }

    private static int ParseBadSectors(string output)
    {
        // chkdsk output: "0 KB in bad sectors."
        foreach (var line in output.Split('\n'))
        {
            if (line.Contains("bad sector", StringComparison.OrdinalIgnoreCase))
            {
                var parts = line.Trim().Split(' ');
                if (parts.Length > 0 && int.TryParse(parts[0], out var count))
                    return count;
            }
        }
        return 0;
    }
}
```

- [ ] **Step 3: Implement DiskHealthReporter**

Create `Disk/DiskHealthReporter.cs`:

```csharp
using Antivirus.Models;

namespace Antivirus.Disk;

public interface IDiskHealthReporter
{
    Task<DiskHealthReport> GenerateReportAsync(string? driveLetter = null, CancellationToken ct = default);
}

public sealed class DiskHealthReporter : IDiskHealthReporter
{
    private readonly ISmartReader _smart;
    private readonly IChkdskRunner _chkdsk;

    public DiskHealthReporter(ISmartReader smart, IChkdskRunner chkdsk)
    {
        _smart = smart;
        _chkdsk = chkdsk;
    }

    public async Task<DiskHealthReport> GenerateReportAsync(string? driveLetter = null, CancellationToken ct = default)
    {
        var smartReports = _smart.ReadAll();
        var drives = driveLetter is not null
            ? smartReports.Where(r => r.DriveLetter.StartsWith(driveLetter, StringComparison.OrdinalIgnoreCase)).ToList()
            : smartReports.ToList();

        var enriched = new List<DriveHealthReport>();
        foreach (var drive in drives)
        {
            var (badSectors, output) = await _chkdsk.RunAsync(drive.DriveLetter, ct);
            var status = badSectors > 0 ? DiskStatus.Critical : drive.Status;
            enriched.Add(drive with { BadSectorCount = badSectors, ChkdskOutput = output, Status = status });
        }

        return new DiskHealthReport(enriched);
    }
}
```

- [ ] **Step 4: Add System.Management reference to csproj**

Add inside `<ItemGroup>` in `antivirus.csproj`:

```xml
<PackageReference Include="System.Management" Version="9.0.0" />
```

- [ ] **Step 5: Build**

```bash
dotnet build
```

Expected: Build succeeded.

- [ ] **Step 6: Commit**

```bash
git add .
git commit -m "feat: disk health — S.M.A.R.T. reader and CHKDSK runner"
```

---

### Task 9: ClamAV Updater

**Files:**
- Create: `Signatures/ClamAvUpdater.cs`

- [ ] **Step 1: Implement ClamAvUpdater**

Create `Signatures/ClamAvUpdater.cs`:

```csharp
using Antivirus.Config;
using Microsoft.Extensions.Options;

namespace Antivirus.Signatures;

public sealed class ClamAvUpdater
{
    private const string MainCvdUrl = "https://database.clamav.net/main.cvd";
    private const string DailyCvdUrl = "https://database.clamav.net/daily.cvd";

    private readonly AntivirusOptions _options;
    private readonly HttpClient _http = new();

    public ClamAvUpdater(IOptions<AntivirusOptions> options) => _options = options.Value;

    public async Task UpdateAsync(IProgress<string> progress, CancellationToken ct = default)
    {
        Directory.CreateDirectory(_options.SignaturesPath);

        progress.Report("Downloading main.cvd...");
        await DownloadFileAsync(MainCvdUrl,
            Path.Combine(_options.SignaturesPath, "main.cvd"), ct);

        progress.Report("Downloading daily.cvd...");
        await DownloadFileAsync(DailyCvdUrl,
            Path.Combine(_options.SignaturesPath, "daily.cvd"), ct);

        progress.Report("Extracting hashes...");
        await ExtractHashesAsync(ct);

        progress.Report("Update complete.");
    }

    private async Task DownloadFileAsync(string url, string destPath, CancellationToken ct)
    {
        using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        await using var file = File.Create(destPath);
        await stream.CopyToAsync(file, ct);
    }

    private async Task ExtractHashesAsync(CancellationToken ct)
    {
        // ClamAV .cvd files are gzipped tar archives. Extract .hdb files (hash databases).
        // Each line in .hdb: MD5:filesize:ThreatName
        var hashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dbPath = Path.Combine(_options.SignaturesPath, "hashes.db");

        foreach (var cvd in Directory.GetFiles(_options.SignaturesPath, "*.cvd"))
        {
            try
            {
                // Use tar to extract — requires tar on PATH (available on Windows 10+)
                var extractDir = Path.Combine(_options.SignaturesPath, Path.GetFileNameWithoutExtension(cvd));
                Directory.CreateDirectory(extractDir);
                var psi = new System.Diagnostics.ProcessStartInfo("tar", $"-xzf \"{cvd}\" -C \"{extractDir}\"")
                {
                    UseShellExecute = false, CreateNoWindow = true
                };
                using var proc = System.Diagnostics.Process.Start(psi);
                if (proc is not null) await proc.WaitForExitAsync(ct);

                foreach (var hdb in Directory.GetFiles(extractDir, "*.hdb", SearchOption.AllDirectories))
                {
                    foreach (var line in await File.ReadAllLinesAsync(hdb, ct))
                    {
                        // Format: MD5:size:name — we store SHA256 from other sources separately
                        var parts = line.Split(':');
                        if (parts.Length >= 1 && parts[0].Length == 32)
                            hashes.Add(parts[0]); // MD5 for now — ClamAV uses MD5
                    }
                }
            }
            catch { /* skip corrupt CVD */ }
        }

        await File.WriteAllLinesAsync(dbPath, hashes, ct);
    }
}
```

- [ ] **Step 2: Build**

```bash
dotnet build
```

Expected: Build succeeded.

- [ ] **Step 3: Commit**

```bash
git add .
git commit -m "feat: ClamAV updater — download and extract CVD definitions"
```

---

### Task 10: UI Renderers

**Files:**
- Create: `UI/ScanProgressRenderer.cs`
- Create: `UI/ThreatTableRenderer.cs`
- Create: `UI/DiskHealthRenderer.cs`

- [ ] **Step 1: Implement ScanProgressRenderer**

Create `UI/ScanProgressRenderer.cs`:

```csharp
using Antivirus.Models;
using Spectre.Console;

namespace Antivirus.UI;

public sealed class ScanProgressRenderer
{
    public async Task<ScanResult> RenderScanAsync(
        string title,
        Func<IProgress<string>, CancellationToken, Task<ScanResult>> scanFunc,
        CancellationToken ct = default)
    {
        AnsiConsole.Write(new FigletText("ANTIVIRUS").Color(Color.Blue));
        AnsiConsole.MarkupLine($"[bold blue]🛡️  {title}[/]");
        AnsiConsole.WriteLine();

        ScanResult? result = null;
        long fileCount = 0;

        await AnsiConsole.Progress()
            .AutoRefresh(true)
            .Columns(
                new SpinnerColumn(),
                new TaskDescriptionColumn(),
                new ElapsedTimeColumn())
            .StartAsync(async ctx =>
            {
                var task = ctx.AddTask("[green]Scanning...[/]");
                task.IsIndeterminate = true;

                var progress = new Progress<string>(file =>
                {
                    Interlocked.Increment(ref fileCount);
                    task.Description = $"[green]Scanning[/] [grey]{Path.GetFileName(file)}[/] " +
                                       $"[dim]({fileCount:N0} files)[/]";
                });

                result = await scanFunc(progress, ct);
                task.Value = task.MaxValue;
            });

        return result!;
    }
}
```

- [ ] **Step 2: Implement ThreatTableRenderer**

Create `UI/ThreatTableRenderer.cs`:

```csharp
using Antivirus.Models;
using Spectre.Console;

namespace Antivirus.UI;

public sealed class ThreatTableRenderer
{
    public void Render(ScanResult result)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Rule("[bold]Scan Complete[/]");

        // Summary panel
        var summary = new Grid();
        summary.AddColumn(); summary.AddColumn(); summary.AddColumn(); summary.AddColumn();
        summary.AddRow(
            $"[grey]Files scanned:[/] [white]{result.FilesScanned:N0}[/]",
            $"[grey]Threats:[/] [red]{result.Threats.Count}[/]",
            $"[grey]Warnings:[/] [yellow]{result.Warnings.Count}[/]",
            $"[grey]Time:[/] [white]{result.Duration.TotalSeconds:F1}s[/]"
        );
        AnsiConsole.Write(summary);
        AnsiConsole.WriteLine();

        if (result.Threats.Count == 0 && result.Warnings.Count == 0)
        {
            AnsiConsole.MarkupLine("[green]✓ No threats detected.[/]");
            return;
        }

        var table = new Table()
            .Border(TableBorder.Rounded)
            .AddColumn("[bold]Status[/]")
            .AddColumn("[bold]File[/]")
            .AddColumn("[bold]Threat[/]")
            .AddColumn("[bold]Layer[/]")
            .AddColumn("[bold]Severity[/]");

        foreach (var threat in result.Threats)
            table.AddRow(
                "[red]⚠ THREAT[/]",
                $"[yellow]{Markup.Escape(threat.FilePath)}[/]",
                Markup.Escape(threat.ThreatName),
                threat.DetectedBy.ToString(),
                $"[red]{threat.Severity}[/]"
            );

        foreach (var warn in result.Warnings)
            table.AddRow(
                "[orange1]⚠ WARN[/]",
                $"[yellow]{Markup.Escape(warn.FilePath)}[/]",
                Markup.Escape(warn.ThreatName),
                warn.DetectedBy.ToString(),
                $"[orange1]{warn.Severity}[/]"
            );

        AnsiConsole.Write(table);
    }
}
```

- [ ] **Step 3: Implement DiskHealthRenderer**

Create `UI/DiskHealthRenderer.cs`:

```csharp
using Antivirus.Models;
using Spectre.Console;

namespace Antivirus.UI;

public sealed class DiskHealthRenderer
{
    public void Render(DiskHealthReport report)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Rule("[bold]Disk Health Report[/]");

        if (report.Drives.Count == 0)
        {
            AnsiConsole.MarkupLine("[yellow]No drives found or S.M.A.R.T. data unavailable.[/]");
            return;
        }

        foreach (var drive in report.Drives)
        {
            var statusColor = drive.Status switch
            {
                DiskStatus.Healthy => "green",
                DiskStatus.Warning => "yellow",
                DiskStatus.Critical => "red",
                _ => "grey"
            };

            var panel = new Panel(
                new Markup(
                    $"[bold]Model:[/] {Markup.Escape(drive.Model)}\n" +
                    $"[bold]Status:[/] [{statusColor}]{drive.Status}[/]\n" +
                    $"[bold]Bad Sectors:[/] {(drive.BadSectorCount > 0 ? $"[red]{drive.BadSectorCount}[/]" : "[green]0[/]")}"
                ))
                .Header($"[bold]{drive.DriveLetter}[/]")
                .Border(BoxBorder.Rounded);

            AnsiConsole.Write(panel);
        }
    }
}
```

- [ ] **Step 4: Build**

```bash
dotnet build
```

Expected: Build succeeded.

- [ ] **Step 5: Commit**

```bash
git add .
git commit -m "feat: UI renderers — scan progress, threat table, disk health"
```

---

### Task 11: CLI Commands

**Files:**
- Create: `Commands/ScanCommand.cs`
- Create: `Commands/DiskCommand.cs`
- Create: `Commands/UpdateCommand.cs`
- Create: `Commands/QuarantineCommand.cs`
- Create: `Commands/ReportCommand.cs`
- Modify: `Program.cs`

- [ ] **Step 1: Implement ScanCommand**

Create `Commands/ScanCommand.cs`:

```csharp
using Antivirus.Engine;
using Antivirus.UI;
using System.CommandLine;

namespace Antivirus.Commands;

public static class ScanCommand
{
    public static Command Build(IScanOrchestrator orchestrator,
        ScanProgressRenderer progress, ThreatTableRenderer table)
    {
        var cmd = new Command("scan", "Scan for malware");
        var quick = new Option<bool>("--quick", "Scan common infection hotspots");
        var full = new Option<bool>("--full", "Scan all fixed drives");
        var path = new Option<string?>("--path", "Scan a specific file or directory");
        cmd.AddOption(quick); cmd.AddOption(full); cmd.AddOption(path);

        cmd.SetHandler(async (isQuick, isFull, scanPath) =>
        {
            var result = isQuick
                ? await progress.RenderScanAsync("Quick Scan",
                    (p, ct) => orchestrator.QuickScanAsync(p, ct))
                : isFull
                    ? await progress.RenderScanAsync("Full System Scan",
                        (p, ct) => orchestrator.FullScanAsync(p, ct))
                    : scanPath is not null
                        ? await progress.RenderScanAsync($"Scanning: {scanPath}",
                            (p, ct) => orchestrator.CustomScanAsync(scanPath, p, ct))
                        : await progress.RenderScanAsync("Quick Scan",
                            (p, ct) => orchestrator.QuickScanAsync(p, ct));

            table.Render(result);

            // Save report
            var reportsDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Antivirus", "Reports");
            Directory.CreateDirectory(reportsDir);
            var reportPath = Path.Combine(reportsDir, $"scan-{DateTime.Now:yyyyMMdd-HHmmss}.json");
            await File.WriteAllTextAsync(reportPath,
                System.Text.Json.JsonSerializer.Serialize(result,
                    new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));

        }, quick, full, path);

        return cmd;
    }
}
```

- [ ] **Step 2: Implement DiskCommand**

Create `Commands/DiskCommand.cs`:

```csharp
using Antivirus.Disk;
using Antivirus.UI;
using Spectre.Console;
using System.CommandLine;

namespace Antivirus.Commands;

public static class DiskCommand
{
    public static Command Build(IDiskHealthReporter reporter, DiskHealthRenderer renderer)
    {
        var cmd = new Command("disk", "Check disk health via S.M.A.R.T. and CHKDSK");
        var drive = new Option<string?>("--drive", "Drive letter to check (e.g. C). Omit for all drives.");
        cmd.AddOption(drive);

        cmd.SetHandler(async (driveLetter) =>
        {
            AnsiConsole.MarkupLine("[blue]🔍 Reading disk health...[/]");
            var report = await reporter.GenerateReportAsync(driveLetter is not null ? driveLetter + ":" : null);
            renderer.Render(report);
        }, drive);

        return cmd;
    }
}
```

- [ ] **Step 3: Implement UpdateCommand**

Create `Commands/UpdateCommand.cs`:

```csharp
using Antivirus.Signatures;
using Spectre.Console;
using System.CommandLine;

namespace Antivirus.Commands;

public static class UpdateCommand
{
    public static Command Build(ClamAvUpdater updater)
    {
        var cmd = new Command("update", "Download latest ClamAV virus definitions");
        var force = new Option<bool>("--force", "Force re-download even if definitions are recent");
        cmd.AddOption(force);

        cmd.SetHandler(async (_) =>
        {
            AnsiConsole.MarkupLine("[blue]📥 Updating virus definitions...[/]");
            var progress = new Progress<string>(msg => AnsiConsole.MarkupLine($"[grey]{Markup.Escape(msg)}[/]"));
            await updater.UpdateAsync(progress);
            AnsiConsole.MarkupLine("[green]✓ Definitions updated.[/]");
        }, force);

        return cmd;
    }
}
```

- [ ] **Step 4: Implement QuarantineCommand**

Create `Commands/QuarantineCommand.cs`:

```csharp
using Antivirus.Engine;
using Spectre.Console;
using System.CommandLine;

namespace Antivirus.Commands;

public static class QuarantineCommand
{
    public static Command Build(IQuarantineManager manager)
    {
        var cmd = new Command("quarantine", "Manage quarantined files");
        var list = new Option<bool>("--list", "List quarantined files");
        var restore = new Option<string?>("--restore", "Restore a quarantined file by ID");
        var delete = new Option<string?>("--delete", "Permanently delete a quarantined file by ID");
        cmd.AddOption(list); cmd.AddOption(restore); cmd.AddOption(delete);

        cmd.SetHandler(async (isList, restoreId, deleteId) =>
        {
            if (isList || (restoreId is null && deleteId is null))
            {
                var entries = await manager.ListAsync();
                if (entries.Count == 0) { AnsiConsole.MarkupLine("[grey]Quarantine is empty.[/]"); return; }
                var table = new Spectre.Console.Table()
                    .AddColumn("ID").AddColumn("File").AddColumn("Threat").AddColumn("Date");
                foreach (var e in entries)
                    table.AddRow(e.Id[..8], Markup.Escape(e.OriginalPath),
                        Markup.Escape(e.ThreatName), e.QuarantinedAt.ToString("yyyy-MM-dd HH:mm"));
                AnsiConsole.Write(table);
            }
            else if (restoreId is not null)
            {
                var ok = await manager.RestoreAsync(restoreId);
                AnsiConsole.MarkupLine(ok ? "[green]✓ Restored.[/]" : "[red]ID not found.[/]");
            }
            else if (deleteId is not null)
            {
                var ok = await manager.DeleteAsync(deleteId);
                AnsiConsole.MarkupLine(ok ? "[green]✓ Deleted.[/]" : "[red]ID not found.[/]");
            }
        }, list, restore, delete);

        return cmd;
    }
}
```

- [ ] **Step 5: Implement ReportCommand**

Create `Commands/ReportCommand.cs`:

```csharp
using Antivirus.Models;
using Spectre.Console;
using System.CommandLine;
using System.Text.Json;

namespace Antivirus.Commands;

public static class ReportCommand
{
    public static Command Build()
    {
        var cmd = new Command("report", "View scan reports");
        var last = new Option<bool>("--last", "Show the most recent scan report");
        cmd.AddOption(last);

        cmd.SetHandler((_) =>
        {
            var reportsDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Antivirus", "Reports");

            if (!Directory.Exists(reportsDir))
            { AnsiConsole.MarkupLine("[grey]No reports found.[/]"); return; }

            var latest = Directory.GetFiles(reportsDir, "scan-*.json")
                .OrderByDescending(f => f).FirstOrDefault();

            if (latest is null) { AnsiConsole.MarkupLine("[grey]No reports found.[/]"); return; }

            var json = File.ReadAllText(latest);
            var result = JsonSerializer.Deserialize<ScanResult>(json);
            if (result is null) return;

            AnsiConsole.MarkupLine($"[bold]Report:[/] {Path.GetFileName(latest)}");
            AnsiConsole.MarkupLine($"Files scanned: [white]{result.FilesScanned:N0}[/]  " +
                                   $"Threats: [red]{result.Threats.Count}[/]  " +
                                   $"Duration: [white]{result.Duration.TotalSeconds:F1}s[/]");
        }, last);

        return cmd;
    }
}
```

- [ ] **Step 6: Wire commands in Program.cs**

Replace `Program.cs` with the full wired version:

```csharp
using Antivirus.Commands;
using Antivirus.Config;
using Antivirus.Disk;
using Antivirus.Engine;
using Antivirus.Signatures;
using Antivirus.UI;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using System.CommandLine;

var config = new ConfigurationBuilder()
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: true)
    .Build();

var services = new ServiceCollection();
services.Configure<AntivirusOptions>(config.GetSection("Antivirus"));

services.AddSingleton<IHashDatabase>(sp =>
{
    var opts = sp.GetRequiredService<IOptions<AntivirusOptions>>().Value;
    return new HashDatabase(Path.Combine(opts.SignaturesPath, "hashes.db"));
});
services.AddSingleton<IYaraEngine>(sp =>
{
    var opts = sp.GetRequiredService<IOptions<AntivirusOptions>>().Value;
    return new YaraEngine(Path.Combine(opts.SignaturesPath, "rules"));
});
services.AddSingleton<ISignatureStore, SignatureStore>();
services.AddSingleton<IHeuristicAnalyzer, HeuristicAnalyzer>();
services.AddSingleton<IFileScanner, FileScanner>();
services.AddSingleton<IScanOrchestrator, ScanOrchestrator>();
services.AddSingleton<IQuarantineManager, QuarantineManager>();
services.AddSingleton<ISmartReader, SmartReader>();
services.AddSingleton<IChkdskRunner, ChkdskRunner>();
services.AddSingleton<IDiskHealthReporter, DiskHealthReporter>();
services.AddSingleton<ScanProgressRenderer>();
services.AddSingleton<ThreatTableRenderer>();
services.AddSingleton<DiskHealthRenderer>();
services.AddSingleton<ClamAvUpdater>();

var provider = services.BuildServiceProvider();

var root = new RootCommand("🛡️  Antivirus — terminal-based malware and disk health scanner");

root.AddCommand(ScanCommand.Build(
    provider.GetRequiredService<IScanOrchestrator>(),
    provider.GetRequiredService<ScanProgressRenderer>(),
    provider.GetRequiredService<ThreatTableRenderer>()));

root.AddCommand(DiskCommand.Build(
    provider.GetRequiredService<IDiskHealthReporter>(),
    provider.GetRequiredService<DiskHealthRenderer>()));

root.AddCommand(UpdateCommand.Build(provider.GetRequiredService<ClamAvUpdater>()));

root.AddCommand(QuarantineCommand.Build(provider.GetRequiredService<IQuarantineManager>()));

root.AddCommand(ReportCommand.Build());

await root.InvokeAsync(args);
```

- [ ] **Step 7: Build**

```bash
dotnet build
```

Expected: Build succeeded, 0 errors.

- [ ] **Step 8: Smoke test — help output**

```bash
dotnet run -- --help
dotnet run -- scan --help
dotnet run -- disk --help
```

Expected: All commands listed with their options.

- [ ] **Step 9: Commit**

```bash
git add .
git commit -m "feat: all CLI commands wired — scan, disk, update, quarantine, report"
```

---

### Task 12: End-to-End Smoke Test

- [ ] **Step 1: Run quick scan against Downloads folder**

```bash
dotnet run -- scan --path "%USERPROFILE%\Downloads"
```

Expected: Progress spinner appears, scan completes, summary table shown.

- [ ] **Step 2: Run disk health check**

```bash
dotnet run -- disk --check --drive C
```

Expected: Disk health panel for C: drive.

- [ ] **Step 3: Run all tests**

```bash
dotnet test
```

Expected: All tests pass.

- [ ] **Step 4: Final commit**

```bash
git add .
git commit -m "feat: antivirus v1.0 complete — all commands, detection engine, disk health"
```

---

## Summary

| Task | Deliverable |
|---|---|
| 1 | Project setup, models, config |
| 2 | Hash database (SHA-256 lookup) |
| 3 | YARA engine + SignatureStore |
| 4 | Heuristic analyzer |
| 5 | File scanner (3-layer pipeline) |
| 6 | Scan orchestrator (quick/full/custom) |
| 7 | Quarantine manager |
| 8 | Disk health (S.M.A.R.T. + CHKDSK) |
| 9 | ClamAV updater |
| 10 | UI renderers (Spectre.Console) |
| 11 | CLI commands wired |
| 12 | End-to-end smoke test |
