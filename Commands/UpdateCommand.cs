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
            AnsiConsole.MarkupLine("[blue]Updating virus definitions...[/]");
            var progress = new Progress<string>(msg => AnsiConsole.MarkupLine($"[grey]{Markup.Escape(msg)}[/]"));
            await updater.UpdateAsync(progress);
            AnsiConsole.MarkupLine("[green]Definitions updated.[/]");
        }, force);

        return cmd;
    }
}
