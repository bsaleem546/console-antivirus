using Antivirus.Config;
using Antivirus.Models;
using Microsoft.Extensions.Options;
using System.Security.Cryptography;
using System.Text.Json;

namespace Antivirus.Engine;

public interface IQuarantineManager
{
    Task<QuarantineEntry?> QuarantineAsync(ThreatEntry threat);
    Task<IReadOnlyList<QuarantineEntry>> ListAsync();
    Task<bool> RestoreAsync(string id);
    Task<bool> DeleteAsync(string id);
}

public sealed class QuarantineManager : IQuarantineManager
{
    private readonly AntivirusOptions _options;

    public QuarantineManager(IOptions<AntivirusOptions> options) =>
        _options = options.Value;

    public async Task<QuarantineEntry?> QuarantineAsync(ThreatEntry threat)
    {
        if (!File.Exists(threat.FilePath)) return null;

        var id = Guid.NewGuid().ToString("N");
        var destDir = Path.Combine(_options.QuarantinePath, id);
        Directory.CreateDirectory(destDir);

        var sha256 = await ComputeSha256Async(threat.FilePath);
        var destPath = Path.Combine(destDir, Path.GetFileName(threat.FilePath) + ".quarantine");

        var key = Aes.Create();
        key.GenerateKey(); key.GenerateIV();
        var rawBytes = await File.ReadAllBytesAsync(threat.FilePath);
        using var encryptor = key.CreateEncryptor();
        var encrypted = encryptor.TransformFinalBlock(rawBytes, 0, rawBytes.Length);
        await File.WriteAllBytesAsync(destPath, encrypted);

        File.Delete(threat.FilePath);

        var entry = new QuarantineEntry(id, threat.FilePath, destPath,
            threat.ThreatName, sha256, DateTime.UtcNow);

        var metaPath = Path.Combine(destDir, "meta.json");
        await File.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(entry));

        return entry;
    }

    public async Task<IReadOnlyList<QuarantineEntry>> ListAsync()
    {
        if (!Directory.Exists(_options.QuarantinePath)) return [];
        var entries = new List<QuarantineEntry>();
        foreach (var dir in Directory.GetDirectories(_options.QuarantinePath))
        {
            var meta = Path.Combine(dir, "meta.json");
            if (!File.Exists(meta)) continue;
            var json = await File.ReadAllTextAsync(meta);
            var entry = JsonSerializer.Deserialize<QuarantineEntry>(json);
            if (entry is not null) entries.Add(entry);
        }
        return entries;
    }

    public async Task<bool> RestoreAsync(string id)
    {
        var entries = await ListAsync();
        var entry = entries.FirstOrDefault(e => e.Id == id);
        if (entry is null) return false;
        File.Move(entry.QuarantinePath, entry.OriginalPath, overwrite: false);
        Directory.Delete(Path.GetDirectoryName(entry.QuarantinePath)!, recursive: true);
        return true;
    }

    public async Task<bool> DeleteAsync(string id)
    {
        var entries = await ListAsync();
        var entry = entries.FirstOrDefault(e => e.Id == id);
        if (entry is null) return false;
        Directory.Delete(Path.GetDirectoryName(entry.QuarantinePath)!, recursive: true);
        return true;
    }

    private static async Task<string> ComputeSha256Async(string path)
    {
        await using var stream = File.OpenRead(path);
        var hash = await SHA256.HashDataAsync(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
