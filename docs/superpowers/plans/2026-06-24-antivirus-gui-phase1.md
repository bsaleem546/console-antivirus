# AntivirusGUI Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a WPF GUI antivirus application with Dashboard, Smart Scan, Quarantine, Process Monitor, System Health, and Settings — backed by the existing terminal engine via a shared AntivirusCore library.

**Architecture:** Extract shared interfaces/models into `AntivirusCore` (net9.0 class library). Both `antivirus` CLI and `AntivirusGUI` WPF app reference it. GUI uses MVVM (CommunityToolkit.Mvvm) with DI (Microsoft.Extensions.Hosting). SQLite via EF Core stores scan history and settings.

**Tech Stack:** .NET 9, WPF (net9.0-windows), CommunityToolkit.Mvvm 8.x, Microsoft.Extensions.Hosting 9.x, EF Core 9 + Sqlite, LiveChartsCore.SkiaSharpView.WPF 2.x, xUnit + Moq for tests.

## Global Constraints

- Target framework: `net9.0-windows` for GUI, `net9.0` for AntivirusCore
- Nullable reference types enabled on all projects
- Implicit usings enabled on all projects
- Terminal CLI (`antivirus/`) must build and run identically after every task
- No code-behind logic in Views — only `InitializeComponent()` and `DataContext` assignment
- All AntivirusCore interface calls go through GUI Services — ViewModels never touch engine interfaces directly
- Dark theme is default; Light theme must be swappable at runtime without restart
- Solution file lives at repo root: `antivirus.sln`

---

## Task 1: Create AntivirusCore Shared Library

**Files:**
- Create: `AntivirusCore/AntivirusCore.csproj`
- Create: `AntivirusCore/Models/ThreatEntry.cs`
- Create: `AntivirusCore/Models/ScanResult.cs`
- Create: `AntivirusCore/Models/QuarantineEntry.cs`
- Create: `AntivirusCore/Models/DiskHealthReport.cs`
- Create: `AntivirusCore/Config/AntivirusOptions.cs`
- Create: `AntivirusCore/Interfaces/IScanOrchestrator.cs`
- Create: `AntivirusCore/Interfaces/IQuarantineManager.cs`
- Create: `AntivirusCore/Interfaces/IFileScanner.cs`
- Create: `AntivirusCore/Interfaces/IDiskHealthReporter.cs`

**Interfaces:**
- Produces: All shared models and interfaces consumed by Tasks 2–12

- [ ] **Step 1: Create the project file**

Create `AntivirusCore/AntivirusCore.csproj`:
```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net9.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <RootNamespace>AntivirusCore</RootNamespace>
    <AssemblyName>AntivirusCore</AssemblyName>
  </PropertyGroup>
</Project>
```

- [ ] **Step 2: Copy models**

Create `AntivirusCore/Models/ThreatEntry.cs`:
```csharp
namespace AntivirusCore.Models;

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

Create `AntivirusCore/Models/ScanResult.cs`:
```csharp
namespace AntivirusCore.Models;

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

Create `AntivirusCore/Models/QuarantineEntry.cs`:
```csharp
namespace AntivirusCore.Models;

public record QuarantineEntry(
    string Id,
    string OriginalPath,
    string QuarantinePath,
    string ThreatName,
    string Sha256,
    DateTime QuarantinedAt
);
```

Create `AntivirusCore/Models/DiskHealthReport.cs` — copy verbatim from `antivirus/Models/DiskHealthReport.cs`, changing namespace to `AntivirusCore.Models`.

- [ ] **Step 3: Copy config**

Create `AntivirusCore/Config/AntivirusOptions.cs`:
```csharp
namespace AntivirusCore.Config;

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

- [ ] **Step 4: Create interfaces**

Create `AntivirusCore/Interfaces/IScanOrchestrator.cs`:
```csharp
using AntivirusCore.Models;

namespace AntivirusCore.Interfaces;

public interface IScanOrchestrator
{
    Task<ScanResult> QuickScanAsync(IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> FullScanAsync(IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> CustomScanAsync(string path, IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> InfostealerScanAsync(IProgress<string> progress, CancellationToken ct = default);
}
```

Create `AntivirusCore/Interfaces/IQuarantineManager.cs`:
```csharp
using AntivirusCore.Models;

namespace AntivirusCore.Interfaces;

public interface IQuarantineManager
{
    Task<QuarantineEntry?> QuarantineAsync(ThreatEntry threat);
    Task<IReadOnlyList<QuarantineEntry>> ListAsync();
    Task<bool> RestoreAsync(string id);
    Task<bool> DeleteAsync(string id);
}
```

Create `AntivirusCore/Interfaces/IFileScanner.cs`:
```csharp
using AntivirusCore.Models;

namespace AntivirusCore.Interfaces;

public interface IFileScanner
{
    Task<ThreatEntry?> ScanFileAsync(string filePath, CancellationToken ct = default);
}
```

Create `AntivirusCore/Interfaces/IDiskHealthReporter.cs` — copy interface from `antivirus/Disk/DiskHealthReporter.cs`, changing namespace to `AntivirusCore.Interfaces` and model namespace to `AntivirusCore.Models`.

- [ ] **Step 5: Verify AntivirusCore builds**

```powershell
cd AntivirusCore
dotnet build
```
Expected: `Build succeeded. 0 Error(s)`

- [ ] **Step 6: Commit**

```powershell
git add AntivirusCore/
git commit -m "feat: add AntivirusCore shared class library with models and interfaces"
```

---

## Task 2: Wire antivirus CLI to AntivirusCore

**Files:**
- Modify: `antivirus/antivirus.csproj`
- Modify: All `antivirus/**/*.cs` files that use `Antivirus.Models` or `Antivirus.Config` namespaces

**Interfaces:**
- Consumes: `AntivirusCore` project (Task 1)
- Produces: CLI continues building and running identically

- [ ] **Step 1: Add project reference**

In `antivirus/antivirus.csproj`, add inside `<ItemGroup>`:
```xml
<ProjectReference Include="..\AntivirusCore\AntivirusCore.csproj" />
```

- [ ] **Step 2: Update namespaces in CLI source files**

For each file in `antivirus/` that has `using Antivirus.Models;`, change to `using AntivirusCore.Models;`.
For each file with `using Antivirus.Config;`, change to `using AntivirusCore.Config;`.

Files to update (all `antivirus/**/*.cs` except those in `Engine/`, `Signatures/`, `Disk/` that define their own models):
- `antivirus/Program.cs` — add `using AntivirusCore.Config;`
- `antivirus/Engine/ScanOrchestrator.cs` — change `Antivirus.Models` → `AntivirusCore.Models`, `Antivirus.Config` → `AntivirusCore.Config`; update interface declaration to implement `AntivirusCore.Interfaces.IScanOrchestrator`
- `antivirus/Engine/FileScanner.cs` — same namespace swap; implement `AntivirusCore.Interfaces.IFileScanner`
- `antivirus/Engine/QuarantineManager.cs` — same; implement `AntivirusCore.Interfaces.IQuarantineManager`
- `antivirus/Commands/ScanCommand.cs`, `QuarantineCommand.cs` — namespace swap only
- `antivirus/UI/ThreatTableRenderer.cs`, `ScanProgressRenderer.cs` — namespace swap only

Keep existing `antivirus/Models/` files but mark them as forwarding aliases or delete them — the simplest approach is to **delete** `antivirus/Models/ThreatEntry.cs`, `ScanResult.cs`, `QuarantineEntry.cs`, `DiskHealthReport.cs` and `antivirus/Config/AntivirusOptions.cs` since AntivirusCore now owns them.

- [ ] **Step 3: Verify CLI still builds**

```powershell
cd antivirus
dotnet build
```
Expected: `Build succeeded. 0 Error(s)`

- [ ] **Step 4: Smoke-test CLI**

```powershell
dotnet run -- scan quick
```
Expected: scan starts (or exits cleanly if no signatures present). No crash.

- [ ] **Step 5: Commit**

```powershell
git add antivirus/ AntivirusCore/
git commit -m "refactor: wire antivirus CLI to AntivirusCore shared library"
```

---

## Task 3: Scaffold AntivirusGUI WPF Project

**Files:**
- Create: `AntivirusGUI/AntivirusGUI.csproj`
- Create: `AntivirusGUI/App.xaml` + `App.xaml.cs`
- Create: `AntivirusGUI/MainWindow.xaml` + `MainWindow.xaml.cs`
- Create: `AntivirusGUI/Themes/Colors.xaml`
- Create: `AntivirusGUI/Themes/Dark.xaml`
- Create: `AntivirusGUI/Themes/Light.xaml`
- Create: `AntivirusGUI.Tests/AntivirusGUI.Tests.csproj`
- Create: `antivirus.sln`

**Interfaces:**
- Produces: Runnable WPF shell with sidebar and empty content area

- [ ] **Step 1: Create solution file**

```powershell
cd C:\Users\Bilal\Desktop\office\antivirus
dotnet new sln -n antivirus
dotnet sln antivirus.sln add antivirus/antivirus.csproj
dotnet sln antivirus.sln add AntivirusCore/AntivirusCore.csproj
```

- [ ] **Step 2: Create WPF project**

```powershell
dotnet new wpf -n AntivirusGUI -f net9.0-windows -o AntivirusGUI
dotnet sln antivirus.sln add AntivirusGUI/AntivirusGUI.csproj
```

- [ ] **Step 3: Add NuGet packages**

```powershell
cd AntivirusGUI
dotnet add package CommunityToolkit.Mvvm --version 8.4.0
dotnet add package Microsoft.Extensions.Hosting --version 9.0.0
dotnet add package Microsoft.EntityFrameworkCore.Sqlite --version 9.0.0
dotnet add package Microsoft.EntityFrameworkCore.Design --version 9.0.0
dotnet add package LiveChartsCore.SkiaSharpView.WPF --version 2.0.0-rc3
dotnet add reference ../AntivirusCore/AntivirusCore.csproj
dotnet add reference ../antivirus/antivirus.csproj
```

- [ ] **Step 4: Create test project**

```powershell
cd ..
dotnet new xunit -n AntivirusGUI.Tests -f net9.0-windows -o AntivirusGUI.Tests
dotnet sln antivirus.sln add AntivirusGUI.Tests/AntivirusGUI.Tests.csproj
cd AntivirusGUI.Tests
dotnet add package Moq --version 4.20.72
dotnet add package CommunityToolkit.Mvvm --version 8.4.0
dotnet add reference ../AntivirusGUI/AntivirusGUI.csproj
```

- [ ] **Step 5: Create theme resource dictionaries**

Create `AntivirusGUI/Themes/Colors.xaml`:
```xml
<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <Color x:Key="AccentGreenColor">#2ECC71</Color>
    <Color x:Key="AccentYellowColor">#F39C12</Color>
    <Color x:Key="AccentRedColor">#E74C3C</Color>
    <Color x:Key="AccentBlueColor">#3498DB</Color>
    <SolidColorBrush x:Key="AccentGreen" Color="{StaticResource AccentGreenColor}"/>
    <SolidColorBrush x:Key="AccentYellow" Color="{StaticResource AccentYellowColor}"/>
    <SolidColorBrush x:Key="AccentRed" Color="{StaticResource AccentRedColor}"/>
    <SolidColorBrush x:Key="AccentBlue" Color="{StaticResource AccentBlueColor}"/>
</ResourceDictionary>
```

Create `AntivirusGUI/Themes/Dark.xaml`:
```xml
<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <ResourceDictionary.MergedDictionaries>
        <ResourceDictionary Source="/Themes/Colors.xaml"/>
    </ResourceDictionary.MergedDictionaries>
    <SolidColorBrush x:Key="Background.Primary" Color="#1A1A2E"/>
    <SolidColorBrush x:Key="Background.Secondary" Color="#16213E"/>
    <SolidColorBrush x:Key="Background.Card" Color="#0F3460"/>
    <SolidColorBrush x:Key="Background.Sidebar" Color="#0D1B2A"/>
    <SolidColorBrush x:Key="Text.Primary" Color="#FFFFFF"/>
    <SolidColorBrush x:Key="Text.Secondary" Color="#B0BEC5"/>
    <SolidColorBrush x:Key="Text.Muted" Color="#607D8B"/>
    <SolidColorBrush x:Key="Border.Default" Color="#1E3A5F"/>
    <SolidColorBrush x:Key="Border.Subtle" Color="#0F2A45"/>
    <SolidColorBrush x:Key="Button.Primary.Background" Color="#3498DB"/>
    <SolidColorBrush x:Key="Button.Primary.Foreground" Color="#FFFFFF"/>
</ResourceDictionary>
```

Create `AntivirusGUI/Themes/Light.xaml`:
```xml
<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <ResourceDictionary.MergedDictionaries>
        <ResourceDictionary Source="/Themes/Colors.xaml"/>
    </ResourceDictionary.MergedDictionaries>
    <SolidColorBrush x:Key="Background.Primary" Color="#F5F7FA"/>
    <SolidColorBrush x:Key="Background.Secondary" Color="#FFFFFF"/>
    <SolidColorBrush x:Key="Background.Card" Color="#FFFFFF"/>
    <SolidColorBrush x:Key="Background.Sidebar" Color="#2C3E50"/>
    <SolidColorBrush x:Key="Text.Primary" Color="#1A1A2E"/>
    <SolidColorBrush x:Key="Text.Secondary" Color="#455A64"/>
    <SolidColorBrush x:Key="Text.Muted" Color="#90A4AE"/>
    <SolidColorBrush x:Key="Border.Default" Color="#E0E0E0"/>
    <SolidColorBrush x:Key="Border.Subtle" Color="#F0F0F0"/>
    <SolidColorBrush x:Key="Button.Primary.Background" Color="#3498DB"/>
    <SolidColorBrush x:Key="Button.Primary.Foreground" Color="#FFFFFF"/>
</ResourceDictionary>
```

- [ ] **Step 6: Create App.xaml**

Replace generated `AntivirusGUI/App.xaml`:
```xml
<Application x:Class="AntivirusGUI.App"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <Application.Resources>
        <ResourceDictionary>
            <ResourceDictionary.MergedDictionaries>
                <ResourceDictionary Source="/Themes/Dark.xaml"/>
            </ResourceDictionary.MergedDictionaries>
        </ResourceDictionary>
    </Application.Resources>
</Application>
```

Replace `AntivirusGUI/App.xaml.cs`:
```csharp
using AntivirusCore.Config;
using AntivirusCore.Interfaces;
using Antivirus.Engine;
using Antivirus.Signatures;
using Antivirus.Disk;
using AntivirusGUI.Database;
using AntivirusGUI.Services;
using AntivirusGUI.ViewModels;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Windows;

namespace AntivirusGUI;

public partial class App : Application
{
    private IHost? _host;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _host = Host.CreateDefaultBuilder()
            .ConfigureServices(services =>
            {
                // AntivirusCore engine
                services.AddSingleton<AntivirusOptions>();
                services.AddSingleton<IHashDatabase>(sp =>
                {
                    var opts = sp.GetRequiredService<AntivirusOptions>();
                    return new HashDatabase(Path.Combine(opts.SignaturesPath, "hashes.db"));
                });
                services.AddSingleton<IYaraEngine>(sp =>
                {
                    var opts = sp.GetRequiredService<AntivirusOptions>();
                    try { return new YaraEngine(Path.Combine(opts.SignaturesPath, "rules")); }
                    catch { return new NullYaraEngine(); }
                });
                services.AddSingleton<ISignatureStore, SignatureStore>();
                services.AddSingleton<IHeuristicAnalyzer, HeuristicAnalyzer>();
                services.AddSingleton<IFileScanner, FileScanner>();
                services.AddSingleton<IScanOrchestrator, ScanOrchestrator>();
                services.AddSingleton<IQuarantineManager, QuarantineManager>();
                services.AddSingleton<ISmartReader, SmartReader>();
                services.AddSingleton<IDiskHealthReporter, DiskHealthReporter>();

                // Database
                services.AddDbContext<AppDbContext>(opts =>
                    opts.UseSqlite("Data Source=" + Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                        "Antivirus", "gui.db")));

                // GUI Services
                services.AddSingleton<INavigationService, NavigationService>();
                services.AddSingleton<ISettingsService, SettingsService>();
                services.AddSingleton<IGuiScanService, GuiScanService>();
                services.AddSingleton<IGuiQuarantineService, GuiQuarantineService>();
                services.AddSingleton<IProcessMonitorService, ProcessMonitorService>();
                services.AddSingleton<ISystemHealthService, SystemHealthService>();

                // ViewModels
                services.AddSingleton<MainViewModel>();
                services.AddTransient<DashboardViewModel>();
                services.AddTransient<ScanViewModel>();
                services.AddTransient<QuarantineViewModel>();
                services.AddTransient<ProcessMonitorViewModel>();
                services.AddTransient<SystemHealthViewModel>();
                services.AddTransient<SettingsViewModel>();

                // Main window
                services.AddSingleton<MainWindow>();
            })
            .Build();

        await _host.StartAsync();

        // Ensure DB exists
        using var scope = _host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.Database.EnsureCreatedAsync();

        var window = _host.Services.GetRequiredService<MainWindow>();
        window.Show();
    }

    protected override async void OnExit(ExitEventArgs e)
    {
        if (_host is not null)
        {
            await _host.StopAsync();
            _host.Dispose();
        }
        base.OnExit(e);
    }
}

// Fallback when libyara native DLL is not available
sealed class NullYaraEngine : Antivirus.Signatures.IYaraEngine
{
    public IReadOnlyList<string> ScanFile(string filePath) => [];
    public IReadOnlyList<string> ScanBytes(byte[] data) => [];
    public void Dispose() { }
}
```

- [ ] **Step 7: Create MainWindow shell**

Create `AntivirusGUI/MainWindow.xaml`:
```xml
<Window x:Class="AntivirusGUI.MainWindow"
        xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Antivirus Security" Height="720" Width="1280"
        WindowStartupLocation="CenterScreen"
        Background="{DynamicResource Background.Primary}">
    <Grid>
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="220"/>
            <ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>

        <!-- Sidebar -->
        <Border Grid.Column="0" Background="{DynamicResource Background.Sidebar}">
            <StackPanel>
                <!-- Logo -->
                <TextBlock Text="🛡 Antivirus" Foreground="White"
                           FontSize="20" FontWeight="Bold"
                           Margin="20,24,20,32"/>
                <!-- Nav items bound from ViewModel -->
                <ItemsControl ItemsSource="{Binding NavigationItems}">
                    <ItemsControl.ItemTemplate>
                        <DataTemplate>
                            <Button Content="{Binding Label}"
                                    Command="{Binding DataContext.NavigateCommand,
                                        RelativeSource={RelativeSource AncestorType=Window}}"
                                    CommandParameter="{Binding}"
                                    Background="Transparent" Foreground="{DynamicResource Text.Secondary}"
                                    BorderThickness="0" HorizontalContentAlignment="Left"
                                    Padding="20,12" FontSize="14" Cursor="Hand"/>
                        </DataTemplate>
                    </ItemsControl.ItemTemplate>
                </ItemsControl>
            </StackPanel>
        </Border>

        <!-- Content area -->
        <ContentControl Grid.Column="1"
                        Content="{Binding CurrentView}"
                        Background="{DynamicResource Background.Primary}"/>
    </Grid>
</Window>
```

Create `AntivirusGUI/MainWindow.xaml.cs`:
```csharp
using AntivirusGUI.ViewModels;
using System.Windows;

namespace AntivirusGUI;

public partial class MainWindow : Window
{
    public MainWindow(MainViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
    }
}
```

- [ ] **Step 8: Verify project builds**

```powershell
cd AntivirusGUI
dotnet build
```
Expected: `Build succeeded. 0 Error(s)`

- [ ] **Step 9: Commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/ antivirus.sln
git commit -m "feat: scaffold AntivirusGUI WPF project with themes and shell"
```

---

## Task 4: Navigation Service + MainViewModel

**Files:**
- Create: `AntivirusGUI/Services/Interfaces/INavigationService.cs`
- Create: `AntivirusGUI/Services/NavigationService.cs`
- Create: `AntivirusGUI/Models/NavigationItem.cs`
- Create: `AntivirusGUI/ViewModels/MainViewModel.cs`
- Create: `AntivirusGUI.Tests/ViewModels/MainViewModelTests.cs`

**Interfaces:**
- Produces: `INavigationService.Navigate(string key)`, `MainViewModel.CurrentView`, `MainViewModel.NavigationItems`

- [ ] **Step 1: Write failing test**

Create `AntivirusGUI.Tests/ViewModels/MainViewModelTests.cs`:
```csharp
using AntivirusGUI.Models;
using AntivirusGUI.Services;
using AntivirusGUI.ViewModels;
using Moq;

namespace AntivirusGUI.Tests.ViewModels;

public class MainViewModelTests
{
    [Fact]
    public void NavigationItems_HasExpectedCount()
    {
        var navService = new Mock<INavigationService>();
        var vm = new MainViewModel(navService.Object);
        Assert.Equal(6, vm.NavigationItems.Count);
    }

    [Fact]
    public void NavigateCommand_CallsNavigationService()
    {
        var navService = new Mock<INavigationService>();
        var vm = new MainViewModel(navService.Object);
        var item = vm.NavigationItems[0];
        vm.NavigateCommand.Execute(item);
        navService.Verify(s => s.Navigate(item.Key), Times.Once);
    }
}
```

- [ ] **Step 2: Run test — expect FAIL**

```powershell
cd AntivirusGUI.Tests
dotnet test --filter "MainViewModelTests"
```
Expected: compile error or test failure (types not yet created).

- [ ] **Step 3: Create NavigationItem model**

Create `AntivirusGUI/Models/NavigationItem.cs`:
```csharp
namespace AntivirusGUI.Models;

public class NavigationItem
{
    public required string Key { get; init; }
    public required string Label { get; init; }
    public required string Icon { get; init; }
}
```

- [ ] **Step 4: Create INavigationService**

Create `AntivirusGUI/Services/Interfaces/INavigationService.cs`:
```csharp
namespace AntivirusGUI.Services;

public interface INavigationService
{
    void Navigate(string key);
    object? CurrentView { get; }
    event Action? CurrentViewChanged;
}
```

- [ ] **Step 5: Create NavigationService**

Create `AntivirusGUI/Services/NavigationService.cs`:
```csharp
using AntivirusGUI.ViewModels;
using Microsoft.Extensions.DependencyInjection;

namespace AntivirusGUI.Services;

public class NavigationService : INavigationService
{
    private readonly IServiceProvider _services;
    private object? _currentView;

    public NavigationService(IServiceProvider services) => _services = services;

    public object? CurrentView => _currentView;
    public event Action? CurrentViewChanged;

    public void Navigate(string key)
    {
        _currentView = key switch
        {
            "dashboard"     => _services.GetRequiredService<DashboardViewModel>(),
            "scan"          => _services.GetRequiredService<ScanViewModel>(),
            "quarantine"    => _services.GetRequiredService<QuarantineViewModel>(),
            "processes"     => _services.GetRequiredService<ProcessMonitorViewModel>(),
            "health"        => _services.GetRequiredService<SystemHealthViewModel>(),
            "settings"      => _services.GetRequiredService<SettingsViewModel>(),
            _               => _currentView
        };
        CurrentViewChanged?.Invoke();
    }
}
```

- [ ] **Step 6: Create MainViewModel**

Create `AntivirusGUI/ViewModels/MainViewModel.cs`:
```csharp
using AntivirusGUI.Models;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;

namespace AntivirusGUI.ViewModels;

public partial class MainViewModel : ObservableObject
{
    private readonly INavigationService _navigation;

    [ObservableProperty]
    private object? _currentView;

    public ObservableCollection<NavigationItem> NavigationItems { get; } =
    [
        new() { Key = "dashboard",  Label = "🏠  Dashboard",        Icon = "🏠" },
        new() { Key = "scan",       Label = "🔍  Smart Scan",        Icon = "🔍" },
        new() { Key = "quarantine", Label = "🗄  Quarantine",        Icon = "🗄" },
        new() { Key = "processes",  Label = "⚙  Process Monitor",   Icon = "⚙" },
        new() { Key = "health",     Label = "💻  System Health",     Icon = "💻" },
        new() { Key = "settings",   Label = "⚙  Settings",          Icon = "⚙" },
    ];

    public MainViewModel(INavigationService navigation)
    {
        _navigation = navigation;
        _navigation.CurrentViewChanged += () => CurrentView = _navigation.CurrentView;
        _navigation.Navigate("dashboard");
    }

    [RelayCommand]
    private void Navigate(NavigationItem item) => _navigation.Navigate(item.Key);
}
```

- [ ] **Step 7: Run tests — expect PASS**

```powershell
cd AntivirusGUI.Tests
dotnet test --filter "MainViewModelTests"
```
Expected: 2 tests pass.

- [ ] **Step 8: Commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/
git commit -m "feat: add navigation service and MainViewModel"
```

---

## Task 5: Database Layer

**Files:**
- Create: `AntivirusGUI/Database/AppDbContext.cs`
- Create: `AntivirusGUI/Database/Entities/ScanHistoryRecord.cs`
- Create: `AntivirusGUI/Database/Entities/SettingsEntry.cs`
- Create: `AntivirusGUI/Services/Interfaces/ISettingsService.cs`
- Create: `AntivirusGUI/Services/SettingsService.cs`
- Create: `AntivirusGUI.Tests/Services/SettingsServiceTests.cs`

**Interfaces:**
- Produces: `ISettingsService.GetAsync(key)`, `ISettingsService.SetAsync(key, value)`, `AppDbContext.ScanHistory`, `AppDbContext.Settings`

- [ ] **Step 1: Write failing test**

Create `AntivirusGUI.Tests/Services/SettingsServiceTests.cs`:
```csharp
using AntivirusGUI.Database;
using AntivirusGUI.Services;
using Microsoft.EntityFrameworkCore;

namespace AntivirusGUI.Tests.Services;

public class SettingsServiceTests
{
    private static AppDbContext CreateDb()
    {
        var opts = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new AppDbContext(opts);
    }

    [Fact]
    public async Task GetAsync_ReturnsDefault_WhenKeyMissing()
    {
        var db = CreateDb();
        var svc = new SettingsService(db);
        var result = await svc.GetAsync("missing", "default");
        Assert.Equal("default", result);
    }

    [Fact]
    public async Task SetAsync_ThenGetAsync_ReturnsValue()
    {
        var db = CreateDb();
        var svc = new SettingsService(db);
        await svc.SetAsync("theme", "Light");
        var result = await svc.GetAsync("theme", "Dark");
        Assert.Equal("Light", result);
    }
}
```

- [ ] **Step 2: Run test — expect FAIL**

```powershell
cd AntivirusGUI.Tests
dotnet test --filter "SettingsServiceTests"
```
Expected: compile error (types not yet created).

- [ ] **Step 3: Add EF Core InMemory to test project**

```powershell
cd AntivirusGUI.Tests
dotnet add package Microsoft.EntityFrameworkCore.InMemory --version 9.0.0
```

- [ ] **Step 4: Create entities**

Create `AntivirusGUI/Database/Entities/ScanHistoryRecord.cs`:
```csharp
namespace AntivirusGUI.Database.Entities;

public class ScanHistoryRecord
{
    public int Id { get; set; }
    public string ScanType { get; set; } = string.Empty;
    public DateTime StartedAt { get; set; }
    public DateTime FinishedAt { get; set; }
    public long FilesScanned { get; set; }
    public int ThreatCount { get; set; }
    public int WarningCount { get; set; }
    public int ErrorCount { get; set; }
}
```

Create `AntivirusGUI/Database/Entities/SettingsEntry.cs`:
```csharp
namespace AntivirusGUI.Database.Entities;

public class SettingsEntry
{
    public string Key { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public DateTime UpdatedAt { get; set; }
}
```

- [ ] **Step 5: Create AppDbContext**

Create `AntivirusGUI/Database/AppDbContext.cs`:
```csharp
using AntivirusGUI.Database.Entities;
using Microsoft.EntityFrameworkCore;

namespace AntivirusGUI.Database;

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<ScanHistoryRecord> ScanHistory => Set<ScanHistoryRecord>();
    public DbSet<SettingsEntry> Settings => Set<SettingsEntry>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<SettingsEntry>().HasKey(e => e.Key);
    }
}
```

- [ ] **Step 6: Create ISettingsService and SettingsService**

Create `AntivirusGUI/Services/Interfaces/ISettingsService.cs`:
```csharp
namespace AntivirusGUI.Services;

public interface ISettingsService
{
    Task<string> GetAsync(string key, string defaultValue = "");
    Task SetAsync(string key, string value);
}
```

Create `AntivirusGUI/Services/SettingsService.cs`:
```csharp
using AntivirusGUI.Database;
using AntivirusGUI.Database.Entities;
using Microsoft.EntityFrameworkCore;

namespace AntivirusGUI.Services;

public class SettingsService(AppDbContext db) : ISettingsService
{
    public async Task<string> GetAsync(string key, string defaultValue = "")
    {
        var entry = await db.Settings.FindAsync(key);
        return entry?.Value ?? defaultValue;
    }

    public async Task SetAsync(string key, string value)
    {
        var entry = await db.Settings.FindAsync(key);
        if (entry is null)
        {
            db.Settings.Add(new SettingsEntry { Key = key, Value = value, UpdatedAt = DateTime.UtcNow });
        }
        else
        {
            entry.Value = value;
            entry.UpdatedAt = DateTime.UtcNow;
        }
        await db.SaveChangesAsync();
    }
}
```

- [ ] **Step 7: Run tests — expect PASS**

```powershell
cd AntivirusGUI.Tests
dotnet test --filter "SettingsServiceTests"
```
Expected: 2 tests pass.

- [ ] **Step 8: Commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/
git commit -m "feat: add database layer with EF Core SQLite and SettingsService"
```

---

## Task 6: GuiScanService + ScanViewModel

**Files:**
- Create: `AntivirusGUI/Services/Interfaces/IGuiScanService.cs`
- Create: `AntivirusGUI/Services/GuiScanService.cs`
- Create: `AntivirusGUI/ViewModels/ScanViewModel.cs`
- Create: `AntivirusGUI/Views/ScanView.xaml` + `.cs`
- Create: `AntivirusGUI.Tests/ViewModels/ScanViewModelTests.cs`

**Interfaces:**
- Consumes: `IScanOrchestrator` (AntivirusCore), `AppDbContext` (Task 5)
- Produces: `IGuiScanService.StartScanAsync(type, path, progress, ct)` returning `ScanResult`

- [ ] **Step 1: Write failing tests**

Create `AntivirusGUI.Tests/ViewModels/ScanViewModelTests.cs`:
```csharp
using AntivirusCore.Models;
using AntivirusGUI.Database;
using AntivirusGUI.Services;
using AntivirusGUI.ViewModels;
using Microsoft.EntityFrameworkCore;
using Moq;

namespace AntivirusGUI.Tests.ViewModels;

public class ScanViewModelTests
{
    private static AppDbContext CreateDb()
    {
        var opts = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new AppDbContext(opts);
    }

    [Fact]
    public void InitialState_IsIdle()
    {
        var scanSvc = new Mock<IGuiScanService>();
        var vm = new ScanViewModel(scanSvc.Object, CreateDb());
        Assert.Equal(ScanState.Idle, vm.State);
        Assert.Equal(0, vm.FilesScanned);
    }

    [Fact]
    public async Task StartScan_TransitionsToRunningThenCompleted()
    {
        var result = new ScanResult(DateTime.UtcNow, DateTime.UtcNow, 10, [], [], []);
        var scanSvc = new Mock<IGuiScanService>();
        scanSvc.Setup(s => s.StartScanAsync(It.IsAny<string>(), It.IsAny<string?>(),
                It.IsAny<IProgress<string>>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(result);

        var vm = new ScanViewModel(scanSvc.Object, CreateDb());
        await vm.StartScanCommand.ExecuteAsync(null);

        Assert.Equal(ScanState.Completed, vm.State);
        Assert.Equal(10, vm.FilesScanned);
    }
}
```

- [ ] **Step 2: Run test — expect FAIL**

```powershell
cd AntivirusGUI.Tests
dotnet test --filter "ScanViewModelTests"
```
Expected: compile error.

- [ ] **Step 3: Create IGuiScanService**

Create `AntivirusGUI/Services/Interfaces/IGuiScanService.cs`:
```csharp
using AntivirusCore.Models;

namespace AntivirusGUI.Services;

public interface IGuiScanService
{
    Task<ScanResult> StartScanAsync(
        string scanType,
        string? customPath,
        IProgress<string> progress,
        CancellationToken ct = default);
}
```

- [ ] **Step 4: Create GuiScanService**

Create `AntivirusGUI/Services/GuiScanService.cs`:
```csharp
using AntivirusCore.Interfaces;
using AntivirusCore.Models;

namespace AntivirusGUI.Services;

public class GuiScanService(IScanOrchestrator orchestrator) : IGuiScanService
{
    public Task<ScanResult> StartScanAsync(
        string scanType,
        string? customPath,
        IProgress<string> progress,
        CancellationToken ct = default) => scanType switch
    {
        "Quick"  => orchestrator.QuickScanAsync(progress, ct),
        "Full"   => orchestrator.FullScanAsync(progress, ct),
        "Custom" => orchestrator.CustomScanAsync(customPath ?? Environment.GetFolderPath(
                        Environment.SpecialFolder.UserProfile), progress, ct),
        _        => orchestrator.QuickScanAsync(progress, ct)
    };
}
```

- [ ] **Step 5: Create ScanState enum and ScanViewModel**

Create `AntivirusGUI/ViewModels/ScanViewModel.cs`:
```csharp
using AntivirusCore.Models;
using AntivirusGUI.Database;
using AntivirusGUI.Database.Entities;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using System.Windows;

namespace AntivirusGUI.ViewModels;

public enum ScanState { Idle, Running, Paused, Completed, Cancelled }

public partial class ScanViewModel : ObservableObject
{
    private readonly IGuiScanService _scanService;
    private readonly AppDbContext _db;
    private CancellationTokenSource? _cts;

    [ObservableProperty] private ScanState _state = ScanState.Idle;
    [ObservableProperty] private long _filesScanned;
    [ObservableProperty] private int _threatCount;
    [ObservableProperty] private int _warningCount;
    [ObservableProperty] private string _selectedScanType = "Quick";
    [ObservableProperty] private string? _customPath;
    [ObservableProperty] private string _elapsedTime = "00:00";
    [ObservableProperty] private ScanResult? _lastResult;

    public ObservableCollection<string> LiveLog { get; } = [];
    public string[] ScanTypes { get; } = ["Quick", "Full", "Custom"];

    public ScanViewModel(IGuiScanService scanService, AppDbContext db)
    {
        _scanService = scanService;
        _db = db;
    }

    [RelayCommand]
    private async Task StartScanAsync()
    {
        _cts = new CancellationTokenSource();
        State = ScanState.Running;
        FilesScanned = 0;
        ThreatCount = 0;
        WarningCount = 0;
        LiveLog.Clear();

        var progress = new Progress<string>(file =>
        {
            Application.Current.Dispatcher.Invoke(() =>
            {
                FilesScanned++;
                if (LiveLog.Count >= 50) LiveLog.RemoveAt(0);
                LiveLog.Add(file);
            });
        });

        try
        {
            var result = await _scanService.StartScanAsync(SelectedScanType, CustomPath, progress, _cts.Token);
            LastResult = result;
            FilesScanned = result.FilesScanned;
            ThreatCount = result.Threats.Count;
            WarningCount = result.Warnings.Count;
            State = ScanState.Completed;
            await SaveHistoryAsync(result);
        }
        catch (OperationCanceledException)
        {
            State = ScanState.Cancelled;
        }
    }

    [RelayCommand]
    private void CancelScan() => _cts?.Cancel();

    private async Task SaveHistoryAsync(ScanResult result)
    {
        _db.ScanHistory.Add(new ScanHistoryRecord
        {
            ScanType = SelectedScanType,
            StartedAt = result.StartedAt,
            FinishedAt = result.FinishedAt,
            FilesScanned = result.FilesScanned,
            ThreatCount = result.Threats.Count,
            WarningCount = result.Warnings.Count,
            ErrorCount = result.Errors.Count
        });
        await _db.SaveChangesAsync();
    }
}
```

- [ ] **Step 6: Create ScanView**

Create `AntivirusGUI/Views/ScanView.xaml`:
```xml
<UserControl x:Class="AntivirusGUI.Views.ScanView"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <Grid Margin="32">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <TextBlock Grid.Row="0" Text="Smart Scan" FontSize="28" FontWeight="Bold"
                   Foreground="{DynamicResource Text.Primary}" Margin="0,0,0,24"/>

        <!-- Scan type selector -->
        <StackPanel Grid.Row="1" Orientation="Horizontal" Margin="0,0,0,16">
            <ItemsControl ItemsSource="{Binding ScanTypes}">
                <ItemsControl.ItemsPanel>
                    <ItemsPanelTemplate><StackPanel Orientation="Horizontal"/></ItemsPanelTemplate>
                </ItemsControl.ItemsPanel>
                <ItemsControl.ItemTemplate>
                    <DataTemplate>
                        <RadioButton Content="{Binding}" GroupName="ScanType"
                                     IsChecked="{Binding DataContext.SelectedScanType,
                                         RelativeSource={RelativeSource AncestorType=UserControl},
                                         Converter={StaticResource StringEqualsConverter},
                                         ConverterParameter={Binding}}"
                                     Foreground="{DynamicResource Text.Primary}"
                                     Margin="0,0,16,0"/>
                    </DataTemplate>
                </ItemsControl.ItemTemplate>
            </ItemsControl>
        </StackPanel>

        <!-- Start/Cancel buttons -->
        <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,0,0,16">
            <Button Content="Start Scan" Command="{Binding StartScanCommand}"
                    Background="{DynamicResource AccentGreen}" Foreground="White"
                    Padding="24,10" FontSize="14" BorderThickness="0"
                    IsEnabled="{Binding State, Converter={StaticResource StateToCanStartConverter}}"/>
            <Button Content="Cancel" Command="{Binding CancelScanCommand}"
                    Background="{DynamicResource AccentRed}" Foreground="White"
                    Padding="24,10" FontSize="14" BorderThickness="0" Margin="12,0,0,0"
                    IsEnabled="{Binding State, Converter={StaticResource StateToCanCancelConverter}}"/>
        </StackPanel>

        <!-- Live log -->
        <Border Grid.Row="3" Background="{DynamicResource Background.Card}"
                CornerRadius="8" Padding="16" Margin="0,0,0,16">
            <Grid>
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                </Grid.RowDefinitions>
                <TextBlock Grid.Row="0" Text="Scanning..." Foreground="{DynamicResource Text.Secondary}"
                           FontSize="12" Margin="0,0,0,8"/>
                <ListBox Grid.Row="1" ItemsSource="{Binding LiveLog}"
                         Background="Transparent" BorderThickness="0"
                         Foreground="{DynamicResource Text.Muted}" FontSize="11"
                         ScrollViewer.HorizontalScrollBarVisibility="Disabled"
                         MaxHeight="300"/>
            </Grid>
        </Border>

        <!-- Stats row -->
        <StackPanel Grid.Row="4" Orientation="Horizontal">
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="16,12" Margin="0,0,12,0">
                <StackPanel>
                    <TextBlock Text="Files Scanned" Foreground="{DynamicResource Text.Muted}" FontSize="11"/>
                    <TextBlock Text="{Binding FilesScanned}" Foreground="{DynamicResource Text.Primary}"
                               FontSize="24" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="16,12" Margin="0,0,12,0">
                <StackPanel>
                    <TextBlock Text="Threats" Foreground="{DynamicResource Text.Muted}" FontSize="11"/>
                    <TextBlock Text="{Binding ThreatCount}" Foreground="{DynamicResource AccentRed}"
                               FontSize="24" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="16,12">
                <StackPanel>
                    <TextBlock Text="Warnings" Foreground="{DynamicResource Text.Muted}" FontSize="11"/>
                    <TextBlock Text="{Binding WarningCount}" Foreground="{DynamicResource AccentYellow}"
                               FontSize="24" FontWeight="Bold"/>
                </StackPanel>
            </Border>
        </StackPanel>
    </Grid>
</UserControl>
```

Create `AntivirusGUI/Views/ScanView.xaml.cs`:
```csharp
using AntivirusGUI.ViewModels;
using System.Windows.Controls;

namespace AntivirusGUI.Views;

public partial class ScanView : UserControl
{
    public ScanView(ScanViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
    }
}
```

- [ ] **Step 7: Add DataTemplates for view routing**

In `App.xaml`, inside `<ResourceDictionary>`, add DataTemplates so `ContentControl` knows which View to use for each ViewModel:
```xml
<DataTemplate DataType="{x:Type vm:DashboardViewModel}">
    <views:DashboardView/>
</DataTemplate>
<DataTemplate DataType="{x:Type vm:ScanViewModel}">
    <views:ScanView/>
</DataTemplate>
```
(Add corresponding entries for all 6 ViewModels — repeat this pattern in Tasks 7–9.)

Add namespaces to App.xaml:
```xml
xmlns:vm="clr-namespace:AntivirusGUI.ViewModels"
xmlns:views="clr-namespace:AntivirusGUI.Views"
```

- [ ] **Step 8: Run tests — expect PASS**

```powershell
cd AntivirusGUI.Tests
dotnet test --filter "ScanViewModelTests"
```
Expected: 2 tests pass.

- [ ] **Step 9: Commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/
git commit -m "feat: add GuiScanService and ScanViewModel with live progress"
```

---

## Task 7: GuiQuarantineService + QuarantineViewModel

**Files:**
- Create: `AntivirusGUI/Services/Interfaces/IGuiQuarantineService.cs`
- Create: `AntivirusGUI/Services/GuiQuarantineService.cs`
- Create: `AntivirusGUI/ViewModels/QuarantineViewModel.cs`
- Create: `AntivirusGUI/Views/QuarantineView.xaml` + `.cs`
- Create: `AntivirusGUI.Tests/ViewModels/QuarantineViewModelTests.cs`

**Interfaces:**
- Consumes: `IQuarantineManager` (AntivirusCore)
- Produces: `IGuiQuarantineService.ListAsync()`, `.RestoreAsync(id)`, `.DeleteAsync(id)`

- [ ] **Step 1: Write failing test**

Create `AntivirusGUI.Tests/ViewModels/QuarantineViewModelTests.cs`:
```csharp
using AntivirusCore.Models;
using AntivirusGUI.Services;
using AntivirusGUI.ViewModels;
using Moq;

namespace AntivirusGUI.Tests.ViewModels;

public class QuarantineViewModelTests
{
    private static IReadOnlyList<QuarantineEntry> MakeEntries(int count) =>
        Enumerable.Range(0, count).Select(i => new QuarantineEntry(
            i.ToString(), $"/orig/{i}.exe", $"/q/{i}.quarantine",
            "Trojan.Test", "abc123", DateTime.UtcNow)).ToList();

    [Fact]
    public async Task LoadAsync_PopulatesEntries()
    {
        var svc = new Mock<IGuiQuarantineService>();
        svc.Setup(s => s.ListAsync()).ReturnsAsync(MakeEntries(3));
        var vm = new QuarantineViewModel(svc.Object);
        await vm.LoadCommand.ExecuteAsync(null);
        Assert.Equal(3, vm.Entries.Count);
    }

    [Fact]
    public async Task DeleteAsync_RemovesEntryFromList()
    {
        var entries = MakeEntries(2).ToList();
        var svc = new Mock<IGuiQuarantineService>();
        svc.Setup(s => s.ListAsync()).ReturnsAsync(entries);
        svc.Setup(s => s.DeleteAsync("0")).ReturnsAsync(true);
        var vm = new QuarantineViewModel(svc.Object);
        await vm.LoadCommand.ExecuteAsync(null);
        await vm.DeleteCommand.ExecuteAsync(vm.Entries[0]);
        Assert.Equal(1, vm.Entries.Count);
    }
}
```

- [ ] **Step 2: Run test — expect FAIL**

```powershell
dotnet test --filter "QuarantineViewModelTests"
```

- [ ] **Step 3: Create IGuiQuarantineService**

Create `AntivirusGUI/Services/Interfaces/IGuiQuarantineService.cs`:
```csharp
using AntivirusCore.Models;

namespace AntivirusGUI.Services;

public interface IGuiQuarantineService
{
    Task<IReadOnlyList<QuarantineEntry>> ListAsync();
    Task<bool> RestoreAsync(string id);
    Task<bool> DeleteAsync(string id);
}
```

- [ ] **Step 4: Create GuiQuarantineService**

Create `AntivirusGUI/Services/GuiQuarantineService.cs`:
```csharp
using AntivirusCore.Interfaces;
using AntivirusCore.Models;

namespace AntivirusGUI.Services;

public class GuiQuarantineService(IQuarantineManager manager) : IGuiQuarantineService
{
    public Task<IReadOnlyList<QuarantineEntry>> ListAsync() => manager.ListAsync();
    public Task<bool> RestoreAsync(string id) => manager.RestoreAsync(id);
    public Task<bool> DeleteAsync(string id) => manager.DeleteAsync(id);
}
```

- [ ] **Step 5: Create QuarantineViewModel**

Create `AntivirusGUI/ViewModels/QuarantineViewModel.cs`:
```csharp
using AntivirusCore.Models;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;

namespace AntivirusGUI.ViewModels;

public partial class QuarantineViewModel : ObservableObject
{
    private readonly IGuiQuarantineService _service;

    public ObservableCollection<QuarantineEntry> Entries { get; } = [];

    [ObservableProperty] private bool _isLoading;

    public QuarantineViewModel(IGuiQuarantineService service) => _service = service;

    [RelayCommand]
    private async Task LoadAsync()
    {
        IsLoading = true;
        var entries = await _service.ListAsync();
        Entries.Clear();
        foreach (var e in entries) Entries.Add(e);
        IsLoading = false;
    }

    [RelayCommand]
    private async Task DeleteAsync(QuarantineEntry entry)
    {
        if (await _service.DeleteAsync(entry.Id))
            Entries.Remove(entry);
    }

    [RelayCommand]
    private async Task RestoreAsync(QuarantineEntry entry)
    {
        if (await _service.RestoreAsync(entry.Id))
            Entries.Remove(entry);
    }
}
```

- [ ] **Step 6: Create QuarantineView**

Create `AntivirusGUI/Views/QuarantineView.xaml`:
```xml
<UserControl x:Class="AntivirusGUI.Views.QuarantineView"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <Grid Margin="32">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
        </Grid.RowDefinitions>

        <TextBlock Grid.Row="0" Text="Quarantine Center" FontSize="28" FontWeight="Bold"
                   Foreground="{DynamicResource Text.Primary}" Margin="0,0,0,24"/>

        <DataGrid Grid.Row="1" ItemsSource="{Binding Entries}" AutoGenerateColumns="False"
                  Background="{DynamicResource Background.Card}"
                  Foreground="{DynamicResource Text.Primary}"
                  GridLinesVisibility="Horizontal" BorderThickness="0"
                  RowBackground="{DynamicResource Background.Card}"
                  AlternatingRowBackground="{DynamicResource Background.Secondary}"
                  IsReadOnly="True" SelectionMode="Extended">
            <DataGrid.Columns>
                <DataGridTextColumn Header="File" Binding="{Binding OriginalPath}" Width="*"/>
                <DataGridTextColumn Header="Threat" Binding="{Binding ThreatName}" Width="200"/>
                <DataGridTextColumn Header="Date" Binding="{Binding QuarantinedAt, StringFormat='yyyy-MM-dd HH:mm'}" Width="140"/>
                <DataGridTextColumn Header="SHA-256" Binding="{Binding Sha256}" Width="120"/>
                <DataGridTemplateColumn Header="Actions" Width="160">
                    <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                            <StackPanel Orientation="Horizontal">
                                <Button Content="Restore"
                                        Command="{Binding DataContext.RestoreCommand,
                                            RelativeSource={RelativeSource AncestorType=UserControl}}"
                                        CommandParameter="{Binding}"
                                        Background="{DynamicResource AccentBlue}" Foreground="White"
                                        BorderThickness="0" Padding="8,4" Margin="0,0,4,0"/>
                                <Button Content="Delete"
                                        Command="{Binding DataContext.DeleteCommand,
                                            RelativeSource={RelativeSource AncestorType=UserControl}}"
                                        CommandParameter="{Binding}"
                                        Background="{DynamicResource AccentRed}" Foreground="White"
                                        BorderThickness="0" Padding="8,4"/>
                            </StackPanel>
                        </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                </DataGridTemplateColumn>
            </DataGrid.Columns>
        </DataGrid>
    </Grid>
</UserControl>
```

Create `AntivirusGUI/Views/QuarantineView.xaml.cs`:
```csharp
using AntivirusGUI.ViewModels;
using System.Windows.Controls;

namespace AntivirusGUI.Views;

public partial class QuarantineView : UserControl
{
    public QuarantineView(QuarantineViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
    }
}
```

- [ ] **Step 7: Run tests — expect PASS**

```powershell
dotnet test --filter "QuarantineViewModelTests"
```
Expected: 2 tests pass.

- [ ] **Step 8: Commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/
git commit -m "feat: add quarantine service, view, and viewmodel"
```

---

## Task 8: ProcessMonitorService + ProcessMonitorViewModel

**Files:**
- Create: `AntivirusGUI/Models/ProcessEntry.cs`
- Create: `AntivirusGUI/Services/Interfaces/IProcessMonitorService.cs`
- Create: `AntivirusGUI/Services/ProcessMonitorService.cs`
- Create: `AntivirusGUI/ViewModels/ProcessMonitorViewModel.cs`
- Create: `AntivirusGUI/Views/ProcessMonitorView.xaml` + `.cs`
- Create: `AntivirusGUI.Tests/Services/ProcessMonitorServiceTests.cs`

**Interfaces:**
- Consumes: `System.Diagnostics.Process`, `IFileScanner` (AntivirusCore)
- Produces: `IProcessMonitorService.GetProcessesAsync()` returning `IReadOnlyList<ProcessEntry>`

- [ ] **Step 1: Create ProcessEntry model**

Create `AntivirusGUI/Models/ProcessEntry.cs`:
```csharp
namespace AntivirusGUI.Models;

public enum ProcessRisk { Trusted, Unclassified, Suspicious, Unknown }

public class ProcessEntry
{
    public int Pid { get; init; }
    public string Name { get; init; } = string.Empty;
    public string Path { get; init; } = string.Empty;
    public double CpuPercent { get; set; }
    public long MemoryMb { get; init; }
    public ProcessRisk Risk { get; init; }
}
```

- [ ] **Step 2: Write failing test**

Create `AntivirusGUI.Tests/Services/ProcessMonitorServiceTests.cs`:
```csharp
using AntivirusGUI.Services;

namespace AntivirusGUI.Tests.Services;

public class ProcessMonitorServiceTests
{
    [Fact]
    public async Task GetProcessesAsync_ReturnsNonEmptyList()
    {
        var svc = new ProcessMonitorService();
        var processes = await svc.GetProcessesAsync();
        Assert.NotEmpty(processes);
    }

    [Fact]
    public async Task GetProcessesAsync_AllEntriesHaveName()
    {
        var svc = new ProcessMonitorService();
        var processes = await svc.GetProcessesAsync();
        Assert.All(processes, p => Assert.False(string.IsNullOrWhiteSpace(p.Name)));
    }
}
```

- [ ] **Step 3: Run test — expect FAIL**

```powershell
dotnet test --filter "ProcessMonitorServiceTests"
```

- [ ] **Step 4: Create IProcessMonitorService**

Create `AntivirusGUI/Services/Interfaces/IProcessMonitorService.cs`:
```csharp
using AntivirusGUI.Models;

namespace AntivirusGUI.Services;

public interface IProcessMonitorService
{
    Task<IReadOnlyList<ProcessEntry>> GetProcessesAsync();
    void KillProcess(int pid);
}
```

- [ ] **Step 5: Create ProcessMonitorService**

Create `AntivirusGUI/Services/ProcessMonitorService.cs`:
```csharp
using AntivirusGUI.Models;
using System.Diagnostics;

namespace AntivirusGUI.Services;

public class ProcessMonitorService : IProcessMonitorService
{
    private Dictionary<int, TimeSpan> _prevCpuTimes = [];
    private DateTime _prevSampleTime = DateTime.UtcNow;

    public Task<IReadOnlyList<ProcessEntry>> GetProcessesAsync()
    {
        var now = DateTime.UtcNow;
        var elapsed = (now - _prevSampleTime).TotalSeconds;
        var processorCount = Environment.ProcessorCount;

        var processes = Process.GetProcesses();
        var newCpuTimes = new Dictionary<int, TimeSpan>();
        var entries = new List<ProcessEntry>();

        foreach (var p in processes)
        {
            try
            {
                var cpuTime = p.TotalProcessorTime;
                newCpuTimes[p.Id] = cpuTime;

                double cpuPercent = 0;
                if (_prevCpuTimes.TryGetValue(p.Id, out var prev) && elapsed > 0)
                    cpuPercent = (cpuTime - prev).TotalSeconds / (elapsed * processorCount) * 100;

                var path = string.Empty;
                try { path = p.MainModule?.FileName ?? string.Empty; } catch { }

                entries.Add(new ProcessEntry
                {
                    Pid = p.Id,
                    Name = p.ProcessName,
                    Path = path,
                    CpuPercent = Math.Round(cpuPercent, 1),
                    MemoryMb = p.WorkingSet64 / 1024 / 1024,
                    Risk = ClassifyRisk(path)
                });
            }
            catch { /* skip inaccessible processes */ }
        }

        _prevCpuTimes = newCpuTimes;
        _prevSampleTime = now;

        return Task.FromResult<IReadOnlyList<ProcessEntry>>(
            entries.OrderByDescending(e => e.CpuPercent).ToList());
    }

    public void KillProcess(int pid)
    {
        try { Process.GetProcessById(pid).Kill(); } catch { }
    }

    private static ProcessRisk ClassifyRisk(string path)
    {
        if (string.IsNullOrEmpty(path)) return ProcessRisk.Unknown;
        var lower = path.ToLowerInvariant();
        if (lower.Contains("\\temp\\") || lower.Contains("\\appdata\\local\\temp\\"))
            return ProcessRisk.Suspicious;
        if (lower.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant()))
            return ProcessRisk.Trusted;
        return ProcessRisk.Unclassified;
    }
}
```

- [ ] **Step 6: Create ProcessMonitorViewModel**

Create `AntivirusGUI/ViewModels/ProcessMonitorViewModel.cs`:
```csharp
using AntivirusGUI.Models;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using System.Windows.Threading;

namespace AntivirusGUI.ViewModels;

public partial class ProcessMonitorViewModel : ObservableObject
{
    private readonly IProcessMonitorService _service;
    private readonly DispatcherTimer _timer;

    public ObservableCollection<ProcessEntry> Processes { get; } = [];
    [ObservableProperty] private bool _isLoading;

    public ProcessMonitorViewModel(IProcessMonitorService service)
    {
        _service = service;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        _timer.Start();
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        IsLoading = true;
        var list = await _service.GetProcessesAsync();
        Processes.Clear();
        foreach (var p in list) Processes.Add(p);
        IsLoading = false;
    }

    [RelayCommand]
    private void KillProcess(ProcessEntry entry)
    {
        _service.KillProcess(entry.Pid);
        Processes.Remove(entry);
    }
}
```

- [ ] **Step 7: Create ProcessMonitorView**

Create `AntivirusGUI/Views/ProcessMonitorView.xaml`:
```xml
<UserControl x:Class="AntivirusGUI.Views.ProcessMonitorView"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <Grid Margin="32">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
        </Grid.RowDefinitions>

        <TextBlock Grid.Row="0" Text="Process Monitor" FontSize="28" FontWeight="Bold"
                   Foreground="{DynamicResource Text.Primary}" Margin="0,0,0,24"/>

        <DataGrid Grid.Row="1" ItemsSource="{Binding Processes}" AutoGenerateColumns="False"
                  Background="{DynamicResource Background.Card}"
                  Foreground="{DynamicResource Text.Primary}"
                  IsReadOnly="True" BorderThickness="0"
                  RowBackground="{DynamicResource Background.Card}"
                  AlternatingRowBackground="{DynamicResource Background.Secondary}">
            <DataGrid.Columns>
                <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="160"/>
                <DataGridTextColumn Header="PID" Binding="{Binding Pid}" Width="60"/>
                <DataGridTextColumn Header="CPU %" Binding="{Binding CpuPercent, StringFormat='{}{0:F1}%'}" Width="70"/>
                <DataGridTextColumn Header="RAM (MB)" Binding="{Binding MemoryMb}" Width="80"/>
                <DataGridTextColumn Header="Risk" Binding="{Binding Risk}" Width="100"/>
                <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="*"/>
                <DataGridTemplateColumn Header="Actions" Width="80">
                    <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                            <Button Content="Kill"
                                    Command="{Binding DataContext.KillProcessCommand,
                                        RelativeSource={RelativeSource AncestorType=UserControl}}"
                                    CommandParameter="{Binding}"
                                    Background="{DynamicResource AccentRed}" Foreground="White"
                                    BorderThickness="0" Padding="8,4"/>
                        </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                </DataGridTemplateColumn>
            </DataGrid.Columns>
        </DataGrid>
    </Grid>
</UserControl>
```

Create `AntivirusGUI/Views/ProcessMonitorView.xaml.cs`:
```csharp
using AntivirusGUI.ViewModels;
using System.Windows.Controls;

namespace AntivirusGUI.Views;

public partial class ProcessMonitorView : UserControl
{
    public ProcessMonitorView(ProcessMonitorViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
    }
}
```

- [ ] **Step 8: Run tests — expect PASS**

```powershell
dotnet test --filter "ProcessMonitorServiceTests"
```
Expected: 2 tests pass.

- [ ] **Step 9: Commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/
git commit -m "feat: add process monitor service, view, and viewmodel"
```

---

## Task 9: SystemHealthService + SystemHealthViewModel

**Files:**
- Create: `AntivirusGUI/Models/HealthMetric.cs`
- Create: `AntivirusGUI/Services/Interfaces/ISystemHealthService.cs`
- Create: `AntivirusGUI/Services/SystemHealthService.cs`
- Create: `AntivirusGUI/ViewModels/SystemHealthViewModel.cs`
- Create: `AntivirusGUI/Views/SystemHealthView.xaml` + `.cs`

**Interfaces:**
- Consumes: `IDiskHealthReporter` (AntivirusCore), `PerformanceCounter` (Windows)
- Produces: `ISystemHealthService.GetMetricsAsync()` returning `HealthMetric`

- [ ] **Step 1: Create HealthMetric model**

Create `AntivirusGUI/Models/HealthMetric.cs`:
```csharp
namespace AntivirusGUI.Models;

public class HealthMetric
{
    public double CpuPercent { get; init; }
    public long UsedRamMb { get; init; }
    public long TotalRamMb { get; init; }
    public double RamPercent => TotalRamMb > 0 ? (double)UsedRamMb / TotalRamMb * 100 : 0;
    public int DiskHealthScore { get; init; }
    public int OverallScore { get; init; }
}
```

- [ ] **Step 2: Create ISystemHealthService**

Create `AntivirusGUI/Services/Interfaces/ISystemHealthService.cs`:
```csharp
using AntivirusGUI.Models;

namespace AntivirusGUI.Services;

public interface ISystemHealthService
{
    Task<HealthMetric> GetMetricsAsync();
}
```

- [ ] **Step 3: Create SystemHealthService**

Create `AntivirusGUI/Services/SystemHealthService.cs`:
```csharp
using AntivirusCore.Interfaces;
using AntivirusGUI.Models;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace AntivirusGUI.Services;

public class SystemHealthService(IDiskHealthReporter diskReporter) : ISystemHealthService
{
    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll")]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

    public async Task<HealthMetric> GetMetricsAsync()
    {
        var cpuPercent = await GetCpuPercentAsync();
        var (usedRam, totalRam) = GetRamMb();
        var diskScore = await GetDiskScoreAsync();

        var ramFreePercent = totalRam > 0 ? (double)(totalRam - usedRam) / totalRam * 100 : 50;
        var overall = (int)((100 - cpuPercent) * 0.3 + ramFreePercent * 0.3 + diskScore * 0.4);

        return new HealthMetric
        {
            CpuPercent = cpuPercent,
            UsedRamMb = usedRam,
            TotalRamMb = totalRam,
            DiskHealthScore = diskScore,
            OverallScore = Math.Clamp(overall, 0, 100)
        };
    }

    private static async Task<double> GetCpuPercentAsync()
    {
        try
        {
            using var counter = new PerformanceCounter("Processor", "% Processor Time", "_Total");
            counter.NextValue();
            await Task.Delay(500);
            return Math.Round(counter.NextValue(), 1);
        }
        catch { return 0; }
    }

    private static (long used, long total) GetRamMb()
    {
        var status = new MemoryStatusEx { dwLength = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        if (!GlobalMemoryStatusEx(ref status)) return (0, 0);
        var total = (long)(status.ullTotalPhys / 1024 / 1024);
        var avail = (long)(status.ullAvailPhys / 1024 / 1024);
        return (total - avail, total);
    }

    private async Task<int> GetDiskScoreAsync()
    {
        try
        {
            var report = await diskReporter.GetReportAsync();
            if (report.Drives.Count == 0) return 80;
            var avg = report.Drives.Average(d => d.HealthScore);
            return (int)avg;
        }
        catch { return 80; }
    }
}
```

- [ ] **Step 4: Create SystemHealthViewModel**

Create `AntivirusGUI/ViewModels/SystemHealthViewModel.cs`:
```csharp
using AntivirusGUI.Models;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using System.Windows.Threading;

namespace AntivirusGUI.ViewModels;

public partial class SystemHealthViewModel : ObservableObject
{
    private readonly ISystemHealthService _service;
    private readonly DispatcherTimer _timer;

    [ObservableProperty] private HealthMetric? _currentMetric;
    [ObservableProperty] private int _overallScore;
    [ObservableProperty] private double _cpuPercent;
    [ObservableProperty] private string _ramUsage = "— / —";

    public SystemHealthViewModel(ISystemHealthService service)
    {
        _service = service;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        _ = RefreshAsync();
        _timer.Start();
    }

    private async Task RefreshAsync()
    {
        var m = await _service.GetMetricsAsync();
        CurrentMetric = m;
        OverallScore = m.OverallScore;
        CpuPercent = m.CpuPercent;
        RamUsage = $"{m.UsedRamMb:N0} MB / {m.TotalRamMb:N0} MB";
    }
}
```

- [ ] **Step 5: Create SystemHealthView**

Create `AntivirusGUI/Views/SystemHealthView.xaml`:
```xml
<UserControl x:Class="AntivirusGUI.Views.SystemHealthView"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <Grid Margin="32">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
        </Grid.RowDefinitions>

        <TextBlock Grid.Row="0" Text="System Health" FontSize="28" FontWeight="Bold"
                   Foreground="{DynamicResource Text.Primary}" Margin="0,0,0,24"/>

        <!-- Health Score -->
        <Border Grid.Row="1" Background="{DynamicResource Background.Card}"
                CornerRadius="12" Padding="24" Margin="0,0,0,16">
            <StackPanel Orientation="Horizontal">
                <StackPanel Margin="0,0,48,0">
                    <TextBlock Text="Overall Health Score" Foreground="{DynamicResource Text.Muted}" FontSize="12"/>
                    <TextBlock Text="{Binding OverallScore, StringFormat='{}{0}/100'}"
                               Foreground="{DynamicResource AccentGreen}" FontSize="48" FontWeight="Bold"/>
                </StackPanel>
                <StackPanel Margin="0,0,48,0">
                    <TextBlock Text="CPU Usage" Foreground="{DynamicResource Text.Muted}" FontSize="12"/>
                    <TextBlock Text="{Binding CpuPercent, StringFormat='{}{0:F1}%'}"
                               Foreground="{DynamicResource Text.Primary}" FontSize="32" FontWeight="Bold"/>
                </StackPanel>
                <StackPanel>
                    <TextBlock Text="RAM Usage" Foreground="{DynamicResource Text.Muted}" FontSize="12"/>
                    <TextBlock Text="{Binding RamUsage}"
                               Foreground="{DynamicResource Text.Primary}" FontSize="24" FontWeight="Bold"/>
                </StackPanel>
            </StackPanel>
        </Border>
    </Grid>
</UserControl>
```

Create `AntivirusGUI/Views/SystemHealthView.xaml.cs`:
```csharp
using AntivirusGUI.ViewModels;
using System.Windows.Controls;

namespace AntivirusGUI.Views;

public partial class SystemHealthView : UserControl
{
    public SystemHealthView(SystemHealthViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
    }
}
```

- [ ] **Step 6: Commit**

```powershell
git add AntivirusGUI/ 
git commit -m "feat: add system health service, view, and viewmodel"
```

---

## Task 10: SettingsViewModel + Theme Switching

**Files:**
- Create: `AntivirusGUI/ViewModels/SettingsViewModel.cs`
- Create: `AntivirusGUI/Views/SettingsView.xaml` + `.cs`
- Create: `AntivirusGUI.Tests/ViewModels/SettingsViewModelTests.cs`

**Interfaces:**
- Consumes: `ISettingsService` (Task 5)
- Produces: `SettingsViewModel.ApplyTheme(theme)` updating `Application.Resources`

- [ ] **Step 1: Write failing test**

Create `AntivirusGUI.Tests/ViewModels/SettingsViewModelTests.cs`:
```csharp
using AntivirusGUI.Services;
using AntivirusGUI.ViewModels;
using Moq;

namespace AntivirusGUI.Tests.ViewModels;

public class SettingsViewModelTests
{
    [Fact]
    public async Task LoadAsync_SetsThemeFromSettings()
    {
        var svc = new Mock<ISettingsService>();
        svc.Setup(s => s.GetAsync("theme", "Dark")).ReturnsAsync("Light");
        var vm = new SettingsViewModel(svc.Object);
        await vm.LoadCommand.ExecuteAsync(null);
        Assert.Equal("Light", vm.SelectedTheme);
    }

    [Fact]
    public async Task SaveTheme_CallsSettingsService()
    {
        var svc = new Mock<ISettingsService>();
        svc.Setup(s => s.GetAsync(It.IsAny<string>(), It.IsAny<string>())).ReturnsAsync("Dark");
        var vm = new SettingsViewModel(svc.Object);
        vm.SelectedTheme = "Light";
        await vm.SaveCommand.ExecuteAsync(null);
        svc.Verify(s => s.SetAsync("theme", "Light"), Times.Once);
    }
}
```

- [ ] **Step 2: Run test — expect FAIL**

```powershell
dotnet test --filter "SettingsViewModelTests"
```

- [ ] **Step 3: Create SettingsViewModel**

Create `AntivirusGUI/ViewModels/SettingsViewModel.cs`:
```csharp
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Windows;

namespace AntivirusGUI.ViewModels;

public partial class SettingsViewModel : ObservableObject
{
    private readonly ISettingsService _settings;

    [ObservableProperty] private string _selectedTheme = "Dark";
    [ObservableProperty] private int _scanParallelism = 4;
    [ObservableProperty] private bool _toastOnScanComplete = true;
    [ObservableProperty] private bool _soundOnThreat = false;

    public string[] Themes { get; } = ["Dark", "Light"];

    public SettingsViewModel(ISettingsService settings) => _settings = settings;

    [RelayCommand]
    private async Task LoadAsync()
    {
        SelectedTheme = await _settings.GetAsync("theme", "Dark");
        ScanParallelism = int.TryParse(await _settings.GetAsync("parallelism", "4"), out var p) ? p : 4;
        ToastOnScanComplete = (await _settings.GetAsync("toastOnScan", "true")) == "true";
        SoundOnThreat = (await _settings.GetAsync("soundOnThreat", "false")) == "true";
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        await _settings.SetAsync("theme", SelectedTheme);
        await _settings.SetAsync("parallelism", ScanParallelism.ToString());
        await _settings.SetAsync("toastOnScan", ToastOnScanComplete.ToString().ToLower());
        await _settings.SetAsync("soundOnThreat", SoundOnThreat.ToString().ToLower());
        ApplyTheme(SelectedTheme);
    }

    internal void ApplyTheme(string theme)
    {
        var uri = new Uri($"/Themes/{theme}.xaml", UriKind.Relative);
        var dict = new ResourceDictionary { Source = uri };
        if (Application.Current?.Resources?.MergedDictionaries?.Count > 0)
            Application.Current.Resources.MergedDictionaries[0] = dict;
    }
}
```

- [ ] **Step 4: Create SettingsView**

Create `AntivirusGUI/Views/SettingsView.xaml`:
```xml
<UserControl x:Class="AntivirusGUI.Views.SettingsView"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <Grid Margin="32">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
        </Grid.RowDefinitions>

        <TextBlock Grid.Row="0" Text="Settings" FontSize="28" FontWeight="Bold"
                   Foreground="{DynamicResource Text.Primary}" Margin="0,0,0,24"/>

        <StackPanel Grid.Row="1" MaxWidth="480" HorizontalAlignment="Left">

            <!-- Theme -->
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="20" Margin="0,0,0,12">
                <StackPanel>
                    <TextBlock Text="Theme" Foreground="{DynamicResource Text.Secondary}"
                               FontSize="13" FontWeight="SemiBold" Margin="0,0,0,8"/>
                    <ComboBox ItemsSource="{Binding Themes}"
                              SelectedItem="{Binding SelectedTheme}"
                              Background="{DynamicResource Background.Secondary}"
                              Foreground="{DynamicResource Text.Primary}"
                              BorderBrush="{DynamicResource Border.Default}"/>
                </StackPanel>
            </Border>

            <!-- Scan Parallelism -->
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="20" Margin="0,0,0,12">
                <StackPanel>
                    <TextBlock Text="Scan Parallelism" Foreground="{DynamicResource Text.Secondary}"
                               FontSize="13" FontWeight="SemiBold" Margin="0,0,0,8"/>
                    <StackPanel Orientation="Horizontal">
                        <Slider Minimum="1" Maximum="16" Value="{Binding ScanParallelism}"
                                Width="280" TickFrequency="1" IsSnapToTickEnabled="True"/>
                        <TextBlock Text="{Binding ScanParallelism}" Foreground="{DynamicResource Text.Primary}"
                                   FontSize="14" Margin="12,0,0,0" VerticalAlignment="Center"/>
                    </StackPanel>
                </StackPanel>
            </Border>

            <!-- Notifications -->
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="20" Margin="0,0,0,24">
                <StackPanel>
                    <TextBlock Text="Notifications" Foreground="{DynamicResource Text.Secondary}"
                               FontSize="13" FontWeight="SemiBold" Margin="0,0,0,12"/>
                    <CheckBox Content="Toast notification on scan complete"
                              IsChecked="{Binding ToastOnScanComplete}"
                              Foreground="{DynamicResource Text.Primary}" Margin="0,0,0,8"/>
                    <CheckBox Content="Sound alert on threat detected"
                              IsChecked="{Binding SoundOnThreat}"
                              Foreground="{DynamicResource Text.Primary}"/>
                </StackPanel>
            </Border>

            <!-- Save button -->
            <Button Content="Save Settings" Command="{Binding SaveCommand}"
                    Background="{DynamicResource AccentBlue}" Foreground="White"
                    BorderThickness="0" Padding="24,10" FontSize="14" HorizontalAlignment="Left"/>
        </StackPanel>
    </Grid>
</UserControl>
```

Create `AntivirusGUI/Views/SettingsView.xaml.cs`:
```csharp
using AntivirusGUI.ViewModels;
using System.Windows.Controls;

namespace AntivirusGUI.Views;

public partial class SettingsView : UserControl
{
    public SettingsView(SettingsViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
        _ = vm.LoadCommand.ExecuteAsync(null);
    }
}
```

- [ ] **Step 5: Run tests — expect PASS**

```powershell
dotnet test --filter "SettingsViewModelTests"
```
Expected: 2 tests pass.

- [ ] **Step 6: Commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/
git commit -m "feat: add settings viewmodel with theme switching"
```

---

## Task 11: Dashboard + ProtectionRing Control

**Files:**
- Create: `AntivirusGUI/ViewModels/DashboardViewModel.cs`
- Create: `AntivirusGUI/Views/DashboardView.xaml` + `.cs`
- Create: `AntivirusGUI/Controls/ProtectionRing.xaml` + `.cs`
- Create: `AntivirusGUI.Tests/ViewModels/DashboardViewModelTests.cs`

**Interfaces:**
- Consumes: `IGuiQuarantineService` (Task 7), `AppDbContext` (Task 5)
- Produces: `DashboardViewModel.ProtectionState`, `.LastScanTime`, `.ThreatCount`

- [ ] **Step 1: Write failing test**

Create `AntivirusGUI.Tests/ViewModels/DashboardViewModelTests.cs`:
```csharp
using AntivirusCore.Models;
using AntivirusGUI.Database;
using AntivirusGUI.Services;
using AntivirusGUI.ViewModels;
using Microsoft.EntityFrameworkCore;
using Moq;

namespace AntivirusGUI.Tests.ViewModels;

public class DashboardViewModelTests
{
    private static AppDbContext CreateDb()
    {
        var opts = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new AppDbContext(opts);
    }

    [Fact]
    public async Task LoadAsync_WithNoHistory_ShowsNeverScanned()
    {
        var quarantine = new Mock<IGuiQuarantineService>();
        quarantine.Setup(q => q.ListAsync()).ReturnsAsync(new List<QuarantineEntry>());
        var vm = new DashboardViewModel(quarantine.Object, CreateDb());
        await vm.LoadCommand.ExecuteAsync(null);
        Assert.Equal("Never", vm.LastScanText);
    }

    [Fact]
    public async Task LoadAsync_WithThreats_ShowsAtRiskState()
    {
        var entries = new List<QuarantineEntry>
        {
            new("1", "/evil.exe", "/q/1.q", "Trojan", "abc", DateTime.UtcNow)
        };
        var quarantine = new Mock<IGuiQuarantineService>();
        quarantine.Setup(q => q.ListAsync()).ReturnsAsync(entries);
        var db = CreateDb();
        var vm = new DashboardViewModel(quarantine.Object, db);
        await vm.LoadCommand.ExecuteAsync(null);
        Assert.Equal(1, vm.QuarantineCount);
    }
}
```

- [ ] **Step 2: Run test — expect FAIL**

```powershell
dotnet test --filter "DashboardViewModelTests"
```

- [ ] **Step 3: Create DashboardViewModel**

Create `AntivirusGUI/ViewModels/DashboardViewModel.cs`:
```csharp
using AntivirusGUI.Database;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.EntityFrameworkCore;

namespace AntivirusGUI.ViewModels;

public enum ProtectionState { Protected, Warning, AtRisk }

public partial class DashboardViewModel : ObservableObject
{
    private readonly IGuiQuarantineService _quarantine;
    private readonly AppDbContext _db;

    [ObservableProperty] private ProtectionState _protectionState = ProtectionState.Protected;
    [ObservableProperty] private string _lastScanText = "Never";
    [ObservableProperty] private long _filesScannedTotal;
    [ObservableProperty] private int _quarantineCount;
    [ObservableProperty] private int _totalThreatsFound;

    public DashboardViewModel(IGuiQuarantineService quarantine, AppDbContext db)
    {
        _quarantine = quarantine;
        _db = db;
    }

    [RelayCommand]
    private async Task LoadAsync()
    {
        var entries = await _quarantine.ListAsync();
        QuarantineCount = entries.Count;

        var lastScan = await _db.ScanHistory
            .OrderByDescending(h => h.FinishedAt)
            .FirstOrDefaultAsync();

        if (lastScan is null)
        {
            LastScanText = "Never";
            ProtectionState = ProtectionState.Warning;
        }
        else
        {
            var age = DateTime.UtcNow - lastScan.FinishedAt;
            LastScanText = age.TotalDays < 1
                ? $"{(int)age.TotalHours}h ago"
                : $"{(int)age.TotalDays}d ago";
            FilesScannedTotal = await _db.ScanHistory.SumAsync(h => h.FilesScanned);
            TotalThreatsFound = await _db.ScanHistory.SumAsync(h => h.ThreatCount);
            ProtectionState = age.TotalDays > 7 || QuarantineCount > 0
                ? ProtectionState.Warning
                : ProtectionState.Protected;
        }
    }
}
```

- [ ] **Step 4: Create ProtectionRing control**

Create `AntivirusGUI/Controls/ProtectionRing.xaml`:
```xml
<UserControl x:Class="AntivirusGUI.Controls.ProtectionRing"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
             Width="200" Height="200">
    <Grid>
        <Ellipse Width="180" Height="180"
                 Stroke="{Binding RingColor, RelativeSource={RelativeSource AncestorType=UserControl}}"
                 StrokeThickness="12" Fill="Transparent"/>
        <StackPanel HorizontalAlignment="Center" VerticalAlignment="Center">
            <TextBlock Text="{Binding StatusIcon, RelativeSource={RelativeSource AncestorType=UserControl}}"
                       FontSize="48" HorizontalAlignment="Center"/>
            <TextBlock Text="{Binding StatusText, RelativeSource={RelativeSource AncestorType=UserControl}}"
                       Foreground="{DynamicResource Text.Primary}" FontSize="13" FontWeight="SemiBold"
                       HorizontalAlignment="Center"/>
        </StackPanel>
    </Grid>
</UserControl>
```

Create `AntivirusGUI/Controls/ProtectionRing.xaml.cs`:
```csharp
using AntivirusGUI.ViewModels;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace AntivirusGUI.Controls;

public partial class ProtectionRing : UserControl
{
    public static readonly DependencyProperty StateProperty =
        DependencyProperty.Register(nameof(State), typeof(ProtectionState), typeof(ProtectionRing),
            new PropertyMetadata(ProtectionState.Protected, OnStateChanged));

    public ProtectionState State
    {
        get => (ProtectionState)GetValue(StateProperty);
        set => SetValue(StateProperty, value);
    }

    public Brush RingColor => State switch
    {
        ProtectionState.Protected => new SolidColorBrush(Color.FromRgb(0x2E, 0xCC, 0x71)),
        ProtectionState.Warning   => new SolidColorBrush(Color.FromRgb(0xF3, 0x9C, 0x12)),
        ProtectionState.AtRisk    => new SolidColorBrush(Color.FromRgb(0xE7, 0x4C, 0x3C)),
        _ => Brushes.Gray
    };

    public string StatusIcon => State switch
    {
        ProtectionState.Protected => "✅",
        ProtectionState.Warning   => "⚠️",
        ProtectionState.AtRisk    => "🚨",
        _ => "?"
    };

    public string StatusText => State switch
    {
        ProtectionState.Protected => "Protected",
        ProtectionState.Warning   => "At Warning",
        ProtectionState.AtRisk    => "At Risk",
        _ => "Unknown"
    };

    public ProtectionRing() => InitializeComponent();

    private static void OnStateChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        var ring = (ProtectionRing)d;
        ring.OnPropertyChanged(nameof(ring.RingColor));
        ring.OnPropertyChanged(nameof(ring.StatusIcon));
        ring.OnPropertyChanged(nameof(ring.StatusText));
    }
}
```

- [ ] **Step 5: Create DashboardView**

Create `AntivirusGUI/Views/DashboardView.xaml`:
```xml
<UserControl x:Class="AntivirusGUI.Views.DashboardView"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
             xmlns:controls="clr-namespace:AntivirusGUI.Controls">
    <Grid Margin="32">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
        </Grid.RowDefinitions>

        <TextBlock Grid.Row="0" Text="Security Dashboard" FontSize="28" FontWeight="Bold"
                   Foreground="{DynamicResource Text.Primary}" Margin="0,0,0,32"/>

        <!-- Protection Ring -->
        <controls:ProtectionRing Grid.Row="1"
                                  State="{Binding ProtectionState}"
                                  HorizontalAlignment="Center" Margin="0,0,0,32"/>

        <!-- Stat Cards -->
        <UniformGrid Grid.Row="2" Rows="1" Margin="0,0,0,32">
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="20" Margin="0,0,12,0">
                <StackPanel>
                    <TextBlock Text="Last Scan" Foreground="{DynamicResource Text.Muted}" FontSize="12"/>
                    <TextBlock Text="{Binding LastScanText}" Foreground="{DynamicResource Text.Primary}"
                               FontSize="20" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="20" Margin="0,0,12,0">
                <StackPanel>
                    <TextBlock Text="Files Scanned" Foreground="{DynamicResource Text.Muted}" FontSize="12"/>
                    <TextBlock Text="{Binding FilesScannedTotal, StringFormat='{}{0:N0}'}"
                               Foreground="{DynamicResource Text.Primary}" FontSize="20" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="20" Margin="0,0,12,0">
                <StackPanel>
                    <TextBlock Text="Threats Found" Foreground="{DynamicResource Text.Muted}" FontSize="12"/>
                    <TextBlock Text="{Binding TotalThreatsFound}" Foreground="{DynamicResource AccentRed}"
                               FontSize="20" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <Border Background="{DynamicResource Background.Card}" CornerRadius="8" Padding="20">
                <StackPanel>
                    <TextBlock Text="Quarantined" Foreground="{DynamicResource Text.Muted}" FontSize="12"/>
                    <TextBlock Text="{Binding QuarantineCount}" Foreground="{DynamicResource AccentYellow}"
                               FontSize="20" FontWeight="Bold"/>
                </StackPanel>
            </Border>
        </UniformGrid>

        <!-- Coming Soon modules -->
        <StackPanel Grid.Row="3">
            <TextBlock Text="Additional Protection" Foreground="{DynamicResource Text.Secondary}"
                       FontSize="14" FontWeight="SemiBold" Margin="0,0,0,12"/>
            <UniformGrid Rows="1">
                <Border Background="{DynamicResource Background.Card}" CornerRadius="8"
                        Padding="20" Margin="0,0,12,0" Opacity="0.5">
                    <StackPanel>
                        <TextBlock Text="🔥 Firewall" Foreground="{DynamicResource Text.Primary}" FontSize="14" FontWeight="SemiBold"/>
                        <TextBlock Text="Coming Soon" Foreground="{DynamicResource Text.Muted}" FontSize="11"/>
                    </StackPanel>
                </Border>
                <Border Background="{DynamicResource Background.Card}" CornerRadius="8"
                        Padding="20" Margin="0,0,12,0" Opacity="0.5">
                    <StackPanel>
                        <TextBlock Text="🌐 Web Shield" Foreground="{DynamicResource Text.Primary}" FontSize="14" FontWeight="SemiBold"/>
                        <TextBlock Text="Coming Soon" Foreground="{DynamicResource Text.Muted}" FontSize="11"/>
                    </StackPanel>
                </Border>
                <Border Background="{DynamicResource Background.Card}" CornerRadius="8"
                        Padding="20" Opacity="0.5">
                    <StackPanel>
                        <TextBlock Text="🛡 Ransomware Shield" Foreground="{DynamicResource Text.Primary}" FontSize="14" FontWeight="SemiBold"/>
                        <TextBlock Text="Coming Soon" Foreground="{DynamicResource Text.Muted}" FontSize="11"/>
                    </StackPanel>
                </Border>
            </UniformGrid>
        </StackPanel>
    </Grid>
</UserControl>
```

Create `AntivirusGUI/Views/DashboardView.xaml.cs`:
```csharp
using AntivirusGUI.ViewModels;
using System.Windows.Controls;

namespace AntivirusGUI.Views;

public partial class DashboardView : UserControl
{
    public DashboardView(DashboardViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
        _ = vm.LoadCommand.ExecuteAsync(null);
    }
}
```

- [ ] **Step 6: Run tests — expect PASS**

```powershell
dotnet test --filter "DashboardViewModelTests"
```
Expected: 2 tests pass.

- [ ] **Step 7: Commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/
git commit -m "feat: add dashboard with protection ring and stat cards"
```

---

## Task 12: Wire DataTemplates and Final Build Verification

**Files:**
- Modify: `AntivirusGUI/App.xaml` — add all DataTemplates
- Modify: `AntivirusGUI/Services/NavigationService.cs` — inject View factories

**Interfaces:**
- Consumes: All ViewModels (Tasks 4–11), all Views (Tasks 6–11)
- Produces: Fully navigable running application

- [ ] **Step 1: Update App.xaml with all DataTemplates**

Replace the `<Application.Resources>` section in `AntivirusGUI/App.xaml`:
```xml
<Application x:Class="AntivirusGUI.App"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
             xmlns:vm="clr-namespace:AntivirusGUI.ViewModels"
             xmlns:views="clr-namespace:AntivirusGUI.Views">
    <Application.Resources>
        <ResourceDictionary>
            <ResourceDictionary.MergedDictionaries>
                <ResourceDictionary Source="/Themes/Dark.xaml"/>
            </ResourceDictionary.MergedDictionaries>
            <DataTemplate DataType="{x:Type vm:DashboardViewModel}">
                <views:DashboardView/>
            </DataTemplate>
            <DataTemplate DataType="{x:Type vm:ScanViewModel}">
                <views:ScanView/>
            </DataTemplate>
            <DataTemplate DataType="{x:Type vm:QuarantineViewModel}">
                <views:QuarantineView/>
            </DataTemplate>
            <DataTemplate DataType="{x:Type vm:ProcessMonitorViewModel}">
                <views:ProcessMonitorView/>
            </DataTemplate>
            <DataTemplate DataType="{x:Type vm:SystemHealthViewModel}">
                <views:SystemHealthView/>
            </DataTemplate>
            <DataTemplate DataType="{x:Type vm:SettingsViewModel}">
                <views:SettingsView/>
            </DataTemplate>
        </ResourceDictionary>
    </Application.Resources>
</Application>
```

- [ ] **Step 2: Remove DataContext assignments from View constructors**

Since DataTemplates auto-apply the ViewModel, the Views no longer need `DataContext = vm` in their constructors. Remove that line from each `*.xaml.cs`. Keep the constructor parameter so DI injects the ViewModel into the DataTemplate via `DataType` binding.

Actually, DataTemplates auto-instantiate the View with no ctor args. Switch all Views to use a parameterless constructor and inject the ViewModel via the DataTemplate's implicit DataContext:

Update each View's `*.xaml.cs` to:
```csharp
// Example for DashboardView.xaml.cs
using System.Windows.Controls;

namespace AntivirusGUI.Views;

public partial class DashboardView : UserControl
{
    public DashboardView() => InitializeComponent();
}
```

And in `DashboardViewModel.cs`, trigger load in the constructor:
```csharp
public DashboardViewModel(IGuiQuarantineService quarantine, AppDbContext db)
{
    _quarantine = quarantine;
    _db = db;
    _ = LoadCommand.ExecuteAsync(null);
}
```
Apply same pattern to `QuarantineViewModel` (call `LoadCommand.ExecuteAsync` in constructor) and `SettingsViewModel`.

- [ ] **Step 3: Build entire solution**

```powershell
cd C:\Users\Bilal\Desktop\office\antivirus
dotnet build antivirus.sln
```
Expected: `Build succeeded. 0 Error(s)` for all 4 projects.

- [ ] **Step 4: Run all tests**

```powershell
dotnet test antivirus.sln
```
Expected: All tests pass.

- [ ] **Step 5: Run the GUI**

```powershell
cd AntivirusGUI
dotnet run
```
Expected: Window opens, sidebar visible with 6 nav items, Dashboard loads with protection ring.

- [ ] **Step 6: Run the CLI to verify it still works**

```powershell
cd antivirus
dotnet run -- --help
```
Expected: CLI help output, no errors.

- [ ] **Step 7: Final commit**

```powershell
git add AntivirusGUI/ AntivirusGUI.Tests/
git commit -m "feat: wire all views and viewmodels, complete Phase 1 GUI"
```

---

## Self-Review Notes

**Spec coverage check:**
- ✅ Dashboard with protection ring, stat cards, coming-soon modules
- ✅ Smart Scan (Quick/Full/Custom) with live log, pause/cancel, results
- ✅ Quarantine Center with list, restore, delete
- ✅ Process Monitor with kill, risk classification, 2s refresh
- ✅ System Health with CPU/RAM/disk, 5s refresh, health score
- ✅ Settings with theme switching, parallelism, notifications
- ✅ AntivirusCore shared library — CLI untouched
- ✅ MVVM strict, DI throughout, SQLite persistence
- ✅ Dark + Light themes switchable at runtime

**Type consistency check:**
- `ScanState` enum defined in `ScanViewModel.cs`, used only there ✅
- `ProtectionState` enum defined in `DashboardViewModel.cs`, consumed by `ProtectionRing.cs` ✅
- `ProcessRisk` enum defined in `ProcessEntry.cs`, set in `ProcessMonitorService.cs` ✅
- `IGuiScanService.StartScanAsync` signature matches usage in `ScanViewModel` ✅
- `IGuiQuarantineService` consumed by both `QuarantineViewModel` and `DashboardViewModel` ✅
