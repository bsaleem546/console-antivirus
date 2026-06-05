using Antivirus.Config;
using Antivirus.Models;
using Microsoft.Extensions.Options;

namespace Antivirus.Engine;

public interface IScanOrchestrator
{
    Task<ScanResult> QuickScanAsync(IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> FullScanAsync(IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> CustomScanAsync(string path, IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> InfostealerScanAsync(IProgress<string> progress, CancellationToken ct = default);
}

public sealed class ScanOrchestrator : IScanOrchestrator
{
    private readonly IFileScanner _scanner;
    private readonly AntivirusOptions _options;

    private static readonly string[] QuickScanPaths =
    [
        Path.GetTempPath(),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
        Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs", "Startup"),
    ];

    // High-value infostealer targets: browser creds, wallets, Discord tokens
    private static string[] InfostealerTargetPaths =>
    [
        // Chrome / Chromium family
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Google", "Chrome", "User Data", "Default"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Microsoft", "Edge", "User Data", "Default"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BraveSoftware", "Brave-Browser", "User Data", "Default"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Opera Software", "Opera Stable"),
        // Firefox
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Mozilla", "Firefox", "Profiles"),
        // Discord tokens
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "discord", "Local Storage", "leveldb"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "discordcanary", "Local Storage", "leveldb"),
        // Crypto wallets
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Exodus", "exodus.wallet"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Electrum", "wallets"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Ethereum", "keystore"),
        // Common drop zones
        Path.GetTempPath(),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
    ];

    public ScanOrchestrator(IFileScanner scanner, IOptions<AntivirusOptions> options)
    {
        _scanner = scanner;
        _options = options.Value;
    }

    public Task<ScanResult> QuickScanAsync(IProgress<string> progress, CancellationToken ct = default) =>
        ScanPathsAsync(QuickScanPaths.Where(Directory.Exists).ToArray(), progress, ct);

    public Task<ScanResult> FullScanAsync(IProgress<string> progress, CancellationToken ct = default)
    {
        var drives = DriveInfo.GetDrives()
            .Where(d => d.IsReady && d.DriveType == DriveType.Fixed)
            .Select(d => d.RootDirectory.FullName)
            .ToArray();
        return ScanPathsAsync(drives, progress, ct);
    }

    public Task<ScanResult> CustomScanAsync(string path, IProgress<string> progress, CancellationToken ct = default) =>
        ScanPathsAsync([path], progress, ct);

    public Task<ScanResult> InfostealerScanAsync(IProgress<string> progress, CancellationToken ct = default) =>
        ScanPathsAsync(InfostealerTargetPaths.Where(p => Directory.Exists(p) || File.Exists(p)).ToArray(), progress, ct);

    private async Task<ScanResult> ScanPathsAsync(string[] roots, IProgress<string> progress, CancellationToken ct)
    {
        var start = DateTime.UtcNow;
        var threats = new System.Collections.Concurrent.ConcurrentBag<ThreatEntry>();
        var warnings = new System.Collections.Concurrent.ConcurrentBag<ThreatEntry>();
        var errors = new System.Collections.Concurrent.ConcurrentBag<string>();
        long fileCount = 0;

        var files = roots.SelectMany(EnumerateFiles);

        var options = new ParallelOptions
        {
            MaxDegreeOfParallelism = _options.ScanParallelism,
            CancellationToken = ct
        };

        await Parallel.ForEachAsync(files, options, async (file, token) =>
        {
            try
            {
                Interlocked.Increment(ref fileCount);
                progress.Report(file);
                var threat = await _scanner.ScanFileAsync(file, token);
                if (threat is null) return;
                if (threat.Severity >= ThreatSeverity.High)
                    threats.Add(threat);
                else
                    warnings.Add(threat);
            }
            catch (Exception ex)
            {
                errors.Add($"{file}: {ex.Message}");
            }
        });

        return new ScanResult(start, DateTime.UtcNow, fileCount,
            threats.ToList(), warnings.ToList(), errors.ToList());
    }

    private IEnumerable<string> EnumerateFiles(string root)
    {
        if (!Directory.Exists(root) && !File.Exists(root))
            yield break;

        if (File.Exists(root))
        {
            yield return root;
            yield break;
        }

        IEnumerator<string>? enumerator = null;
        try
        {
            enumerator = Directory
                .EnumerateFiles(root, "*", new EnumerationOptions
                {
                    IgnoreInaccessible = true,
                    RecurseSubdirectories = true,
                    AttributesToSkip = FileAttributes.ReparsePoint, // skip symlinks/junctions
                })
                .GetEnumerator();
        }
        catch { yield break; }

        while (true)
        {
            string file;
            try
            {
                if (!enumerator.MoveNext()) break;
                file = enumerator.Current;
            }
            catch { continue; } // skip inaccessible directories mid-enumeration

            if (_options.ExcludedPaths.Any(e => file.StartsWith(e, StringComparison.OrdinalIgnoreCase)))
                continue;
            var ext = Path.GetExtension(file).ToLowerInvariant();
            if (_options.ExcludedExtensions.Contains(ext))
                continue;
            yield return file;
        }

        enumerator.Dispose();
    }
}
