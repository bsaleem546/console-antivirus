using AntivirusCore.Interfaces;
using Antivirus.Engine;
using Antivirus.UI;
using Spectre.Console;
using System.CommandLine;

namespace Antivirus.Commands;

public static class ScanCommand
{
    public static Command Build(IScanOrchestrator orchestrator,
        ScanProgressRenderer progress, ThreatTableRenderer table,
        IQuarantineManager quarantine)
    {
        var cmd = new Command("scan", "Scan for malware");
        var quick = new Option<bool>("--quick", "Scan common infection hotspots");
        var full = new Option<bool>("--full", "Scan all fixed drives");
        var stealer = new Option<bool>("--stealer", "Targeted infostealer scan: browsers, wallets, Discord tokens");
        var path = new Option<string?>("--path", "Scan a specific file or directory");
        var fix = new Option<bool>("--fix", "Automatically quarantine all detected threats after scan");
        cmd.AddOption(quick); cmd.AddOption(full); cmd.AddOption(stealer);
        cmd.AddOption(path); cmd.AddOption(fix);

        cmd.SetHandler(async (isQuick, isFull, isStealer, scanPath, autoFix) =>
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

            // Auto-quarantine threats if --fix was passed
            if (autoFix && result.Threats.Count > 0)
            {
                AnsiConsole.WriteLine();
                AnsiConsole.MarkupLine($"[bold red]Auto-quarantining {result.Threats.Count} threat(s)...[/]");
                int quarantined = 0, failed = 0;
                foreach (var threat in result.Threats)
                {
                    var entry = await quarantine.QuarantineAsync(threat);
                    if (entry is not null)
                    {
                        AnsiConsole.MarkupLine($"  [green]Quarantined:[/] {Markup.Escape(Path.GetFileName(threat.FilePath))}");
                        quarantined++;
                    }
                    else
                    {
                        AnsiConsole.MarkupLine($"  [red]Failed:[/] {Markup.Escape(Path.GetFileName(threat.FilePath))} (file may already be gone)");
                        failed++;
                    }
                }
                AnsiConsole.MarkupLine($"\n[bold]{quarantined} quarantined, {failed} failed.[/]");
                AnsiConsole.MarkupLine("[grey]Run 'quarantine --list' to view quarantined files.[/]");
            }
            else if (autoFix && result.Threats.Count == 0)
            {
                AnsiConsole.MarkupLine("[green]No threats to quarantine.[/]");
            }

            // Save report
            var reportsDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Antivirus", "Reports");
            Directory.CreateDirectory(reportsDir);
            var reportPath = Path.Combine(reportsDir, $"scan-{DateTime.Now:yyyyMMdd-HHmmss}.json");
            await File.WriteAllTextAsync(reportPath,
                System.Text.Json.JsonSerializer.Serialize(result,
                    new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));

        }, quick, full, stealer, path, fix);

        return cmd;
    }
}
