using AntivirusCore.Interfaces;
using Antivirus.Engine;
using Spectre.Console;
using System.CommandLine;

namespace Antivirus.Commands;

public static class QuarantineCommand
{
    public static Command Build(IQuarantineManager manager)
    {
        var cmd = new Command("quarantine", "Manage quarantined files");
        var list = new Option<bool>("--list", "List quarantined files");
        var restore = new Option<string?>("--restore", "Restore a quarantined file by ID");
        var delete = new Option<string?>("--delete", "Permanently delete a quarantined file by ID");
        cmd.AddOption(list); cmd.AddOption(restore); cmd.AddOption(delete);

        cmd.SetHandler(async (isList, restoreId, deleteId) =>
        {
            if (isList || (restoreId is null && deleteId is null))
            {
                var entries = await manager.ListAsync();
                if (entries.Count == 0) { AnsiConsole.MarkupLine("[grey]Quarantine is empty.[/]"); return; }
                var table = new Spectre.Console.Table()
                    .AddColumn("ID").AddColumn("File").AddColumn("Threat").AddColumn("Date");
                foreach (var e in entries)
                    table.AddRow(e.Id[..8], Markup.Escape(e.OriginalPath),
                        Markup.Escape(e.ThreatName), e.QuarantinedAt.ToString("yyyy-MM-dd HH:mm"));
                AnsiConsole.Write(table);
            }
            else if (restoreId is not null)
            {
                var ok = await manager.RestoreAsync(restoreId);
                AnsiConsole.MarkupLine(ok ? "[green]Restored.[/]" : "[red]ID not found.[/]");
            }
            else if (deleteId is not null)
            {
                var ok = await manager.DeleteAsync(deleteId);
                AnsiConsole.MarkupLine(ok ? "[green]Deleted.[/]" : "[red]ID not found.[/]");
            }
        }, list, restore, delete);

        return cmd;
    }
}
