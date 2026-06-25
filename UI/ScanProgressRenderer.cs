using AntivirusCore.Models;
using Spectre.Console;

namespace Antivirus.UI;

public sealed class ScanProgressRenderer
{
    public async Task<ScanResult> RenderScanAsync(
        string title,
        Func<IProgress<string>, CancellationToken, Task<ScanResult>> scanFunc,
        CancellationToken ct = default)
    {
        AnsiConsole.Write(new FigletText("ANTIVIRUS").Color(Color.Blue));
        AnsiConsole.MarkupLine($"[bold blue]  {title}[/]");
        AnsiConsole.WriteLine();

        ScanResult? result = null;
        long fileCount = 0;

        await AnsiConsole.Progress()
            .AutoRefresh(true)
            .Columns(
                new SpinnerColumn(),
                new TaskDescriptionColumn(),
                new ElapsedTimeColumn())
            .StartAsync(async ctx =>
            {
                var task = ctx.AddTask("[green]Scanning...[/]");
                task.IsIndeterminate = true;

                var progress = new Progress<string>(file =>
                {
                    Interlocked.Increment(ref fileCount);
                    task.Description = $"[green]Scanning[/] [grey]{Markup.Escape(Path.GetFileName(file))}[/] " +
                                       $"[dim]({fileCount:N0} files)[/]";
                });

                result = await scanFunc(progress, ct);
                task.Value = task.MaxValue;
            });

        return result!;
    }
}
