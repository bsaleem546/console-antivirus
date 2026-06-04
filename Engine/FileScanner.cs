using Antivirus.Models;
using Antivirus.Signatures;
using System.Security.Cryptography;

namespace Antivirus.Engine;

public interface IFileScanner
{
    Task<ThreatEntry?> ScanFileAsync(string filePath, CancellationToken ct = default);
}

public sealed class FileScanner : IFileScanner
{
    private readonly ISignatureStore _signatures;
    private readonly IHeuristicAnalyzer _heuristics;

    public FileScanner(ISignatureStore signatures, IHeuristicAnalyzer heuristics)
    {
        _signatures = signatures;
        _heuristics = heuristics;
    }

    public async Task<ThreatEntry?> ScanFileAsync(string filePath, CancellationToken ct = default)
    {
        if (!File.Exists(filePath)) return null;

        var sha256 = await ComputeSha256Async(filePath, ct);
        if (_signatures.IsKnownMalware(sha256))
            return new ThreatEntry(filePath, "Known.Malware." + sha256[..8],
                ThreatSeverity.Critical, DetectionLayer.Hash, DateTime.UtcNow);

        var yaraMatches = _signatures.MatchYaraRules(filePath);
        if (yaraMatches.Count > 0)
            return new ThreatEntry(filePath, yaraMatches[0],
                ThreatSeverity.High, DetectionLayer.Yara, DateTime.UtcNow);

        var heuristicWarnings = _heuristics.Analyze(filePath);
        if (heuristicWarnings.Count > 0)
            return new ThreatEntry(filePath, heuristicWarnings[0],
                ThreatSeverity.Medium, DetectionLayer.Heuristic, DateTime.UtcNow);

        return null;
    }

    private static async Task<string> ComputeSha256Async(string filePath, CancellationToken ct)
    {
        await using var stream = File.OpenRead(filePath);
        var hash = await SHA256.HashDataAsync(stream, ct);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
