using Antivirus.Commands;
using AntivirusCore.Config;
using AntivirusCore.Interfaces;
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
    try { return new YaraEngine(Path.Combine(opts.SignaturesPath, "rules")); }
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
services.AddSingleton<ScanProgressRenderer>();
services.AddSingleton<ThreatTableRenderer>();
services.AddSingleton<DiskHealthRenderer>();
services.AddSingleton<ClamAvUpdater>();

var provider = services.BuildServiceProvider();

var root = new RootCommand("Antivirus -- terminal-based malware and disk health scanner");

root.AddCommand(ScanCommand.Build(
    provider.GetRequiredService<IScanOrchestrator>(),
    provider.GetRequiredService<ScanProgressRenderer>(),
    provider.GetRequiredService<ThreatTableRenderer>(),
    provider.GetRequiredService<IQuarantineManager>()));

root.AddCommand(DiskCommand.Build(
    provider.GetRequiredService<IDiskHealthReporter>(),
    provider.GetRequiredService<DiskHealthRenderer>()));

root.AddCommand(UpdateCommand.Build(provider.GetRequiredService<ClamAvUpdater>()));
root.AddCommand(QuarantineCommand.Build(provider.GetRequiredService<IQuarantineManager>()));
root.AddCommand(ReportCommand.Build());

await root.InvokeAsync(args);

// Fallback when libyara native DLL is not available
sealed class NullYaraEngine : Antivirus.Signatures.IYaraEngine
{
    public IReadOnlyList<string> ScanFile(string filePath) => [];
    public IReadOnlyList<string> ScanBytes(byte[] data) => [];
    public void Dispose() { }
}
