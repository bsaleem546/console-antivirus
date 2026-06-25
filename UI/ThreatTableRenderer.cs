using AntivirusCore.Models;
using Spectre.Console;

namespace Antivirus.UI;

public sealed class ThreatTableRenderer
{
    public void Render(ScanResult result)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule("[bold]Scan Complete[/]"));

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
            AnsiConsole.MarkupLine("[green]No threats detected.[/]");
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
                "[red]THREAT[/]",
                $"[yellow]{Markup.Escape(threat.FilePath)}[/]",
                Markup.Escape(threat.ThreatName),
                threat.DetectedBy.ToString(),
                $"[red]{threat.Severity}[/]"
            );

        foreach (var warn in result.Warnings)
            table.AddRow(
                "[orange1]WARN[/]",
                $"[yellow]{Markup.Escape(warn.FilePath)}[/]",
                Markup.Escape(warn.ThreatName),
                warn.DetectedBy.ToString(),
                $"[orange1]{warn.Severity}[/]"
            );

        AnsiConsole.Write(table);
    }
}
