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
                // Engine
                services.AddSingleton(_ => new AntivirusOptions());
                services.AddSingleton<IHashDatabase>(sp =>
                {
                    var opts = sp.GetRequiredService<AntivirusOptions>();
                    return new HashDatabase(System.IO.Path.Combine(opts.SignaturesPath, "hashes.db"));
                });
                services.AddSingleton<IYaraEngine>(sp =>
                {
                    var opts = sp.GetRequiredService<AntivirusOptions>();
                    try { return new YaraEngine(System.IO.Path.Combine(opts.SignaturesPath, "rules")); }
                    catch { return new NullYaraEngine(); }
                });
                services.AddSingleton<ISignatureStore, SignatureStore>();
                services.AddSingleton<IHeuristicAnalyzer, HeuristicAnalyzer>();
                services.AddSingleton<IFileScanner, FileScanner>();
                services.AddSingleton<IScanOrchestrator, ScanOrchestrator>();
                services.AddSingleton<IQuarantineManager, QuarantineManager>();
                services.AddSingleton<ISmartReader, SmartReader>();
                services.AddSingleton<IChkdskRunner, ChkdskRunner>();
                services.AddSingleton<IDiskHealthReporter, DiskHealthReporter>();

                // Database
                var dbPath = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "Antivirus", "gui.db");
                System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(dbPath)!);
                services.AddDbContext<AppDbContext>(opts =>
                    opts.UseSqlite($"Data Source={dbPath}"));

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

                services.AddSingleton<MainWindow>();
            })
            .Build();

        await _host.StartAsync();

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

sealed class NullYaraEngine : Antivirus.Signatures.IYaraEngine
{
    public IReadOnlyList<string> ScanFile(string filePath) => [];
    public IReadOnlyList<string> ScanBytes(byte[] data) => [];
    public void Dispose() { }
}
