using AntivirusCore.Interfaces;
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
            AnsiConsole.MarkupLine("[blue]Reading disk health...[/]");
            var report = await reporter.GenerateReportAsync(driveLetter is not null ? driveLetter + ":" : null);
            renderer.Render(report);
        }, drive);

        return cmd;
    }
}
