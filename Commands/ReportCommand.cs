using AntivirusCore.Models;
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
