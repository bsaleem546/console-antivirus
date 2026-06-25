using AntivirusCore.Config;
using Microsoft.Extensions.Options;

namespace Antivirus.Signatures;

public sealed class ClamAvUpdater
{
    private const string MainCvdUrl = "https://database.clamav.net/main.cvd";
    private const string DailyCvdUrl = "https://database.clamav.net/daily.cvd";

    private readonly AntivirusOptions _options;
    private readonly HttpClient _http = new();

    public ClamAvUpdater(IOptions<AntivirusOptions> options) => _options = options.Value;

    public async Task UpdateAsync(IProgress<string> progress, CancellationToken ct = default)
    {
        Directory.CreateDirectory(_options.SignaturesPath);

        progress.Report("Downloading main.cvd...");
        await DownloadFileAsync(MainCvdUrl, Path.Combine(_options.SignaturesPath, "main.cvd"), ct);

        progress.Report("Downloading daily.cvd...");
        await DownloadFileAsync(DailyCvdUrl, Path.Combine(_options.SignaturesPath, "daily.cvd"), ct);

        progress.Report("Extracting hashes...");
        await ExtractHashesAsync(ct);

        progress.Report("Update complete.");
    }

    private async Task DownloadFileAsync(string url, string destPath, CancellationToken ct)
    {
        using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        await using var file = File.Create(destPath);
        await stream.CopyToAsync(file, ct);
    }

    private async Task ExtractHashesAsync(CancellationToken ct)
    {
        var hashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dbPath = Path.Combine(_options.SignaturesPath, "hashes.db");

        foreach (var cvd in Directory.GetFiles(_options.SignaturesPath, "*.cvd"))
        {
            try
            {
                var extractDir = Path.Combine(_options.SignaturesPath, Path.GetFileNameWithoutExtension(cvd));
                Directory.CreateDirectory(extractDir);
                var psi = new System.Diagnostics.ProcessStartInfo("tar", $"-xzf \"{cvd}\" -C \"{extractDir}\"")
                {
                    UseShellExecute = false, CreateNoWindow = true
                };
                using var proc = System.Diagnostics.Process.Start(psi);
                if (proc is not null) await proc.WaitForExitAsync(ct);

                foreach (var hdb in Directory.GetFiles(extractDir, "*.hdb", SearchOption.AllDirectories))
                {
                    foreach (var line in await File.ReadAllLinesAsync(hdb, ct))
                    {
                        var parts = line.Split(':');
                        if (parts.Length >= 1 && parts[0].Length == 32)
                            hashes.Add(parts[0]);
                    }
                }
            }
            catch { }
        }

        await File.WriteAllLinesAsync(dbPath, hashes, ct);
    }
}
