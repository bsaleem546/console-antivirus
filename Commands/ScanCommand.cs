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
        var stealer = new Option<bool>("--stealer", "Targeted infostealer scan: browsers, wallets, Discord tokens");
        var path = new Option<string?>("--path", "Scan a specific file or directory");
        cmd.AddOption(quick); cmd.AddOption(full); cmd.AddOption(stealer); cmd.AddOption(path);

        cmd.SetHandler(async (isQuick, isFull, isStealer, scanPath) =>
        {
            var result = isStealer
                ? await progress.RenderScanAsync("Infostealer Scan — browsers, wallets, Discord",
                    (p, ct) => orchestrator.InfostealerScanAsync(p, ct))
                : isQuick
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

            var reportsDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Antivirus", "Reports");
            Directory.CreateDirectory(reportsDir);
            var reportPath = Path.Combine(reportsDir, $"scan-{DateTime.Now:yyyyMMdd-HHmmss}.json");
            await File.WriteAllTextAsync(reportPath,
                System.Text.Json.JsonSerializer.Serialize(result,
                    new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));

        }, quick, full, stealer, path);

        return cmd;
    }
}
