using AntivirusCore.Models;
using Spectre.Console;

namespace Antivirus.UI;

public sealed class DiskHealthRenderer
{
    public void Render(DiskHealthReport report)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule("[bold]Disk Health Report[/]"));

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
