using System.Diagnostics;

namespace Antivirus.Disk;

public interface IChkdskRunner
{
    Task<(int BadSectors, string Output)> RunAsync(string driveLetter, CancellationToken ct = default);
}

public sealed class ChkdskRunner : IChkdskRunner
{
    public async Task<(int BadSectors, string Output)> RunAsync(string driveLetter, CancellationToken ct = default)
    {
        var drive = driveLetter.TrimEnd('\\', '/');
        var psi = new ProcessStartInfo("chkdsk", $"{drive} /scan /perf")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var process = Process.Start(psi);
        if (process is null) return (0, "Failed to start chkdsk");

        var output = await process.StandardOutput.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);

        var badSectors = ParseBadSectors(output);
        return (badSectors, output);
    }

    private static int ParseBadSectors(string output)
    {
        foreach (var line in output.Split('\n'))
        {
            if (line.Contains("bad sector", StringComparison.OrdinalIgnoreCase))
            {
                var parts = line.Trim().Split(' ');
                if (parts.Length > 0 && int.TryParse(parts[0], out var count))
                    return count;
            }
        }
        return 0;
    }
}
