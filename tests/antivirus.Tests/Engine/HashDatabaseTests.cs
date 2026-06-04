using Antivirus.Signatures;
using Xunit;

namespace Antivirus.Tests.Engine;

public class HashDatabaseTests : IDisposable
{
    private readonly string _dbPath = Path.GetTempFileName();

    [Fact]
    public void Contains_ReturnsFalse_WhenDatabaseEmpty()
    {
        File.WriteAllBytes(_dbPath, []);
        var db = new HashDatabase(_dbPath);
        Assert.False(db.Contains("abc123"));
    }

    [Fact]
    public void Contains_ReturnsTrue_AfterHashAdded()
    {
        var hash = "a3f1" + new string('0', 60); // 64 hex chars
        WriteHashes(_dbPath, [hash]);
        var db = new HashDatabase(_dbPath);
        Assert.True(db.Contains(hash));
    }

    [Fact]
    public void Contains_IsCaseInsensitive()
    {
        var hash = "ABCDEF" + new string('0', 58);
        WriteHashes(_dbPath, [hash]);
        var db = new HashDatabase(_dbPath);
        Assert.True(db.Contains(hash.ToLower()));
    }

    [Fact]
    public void Count_ReturnsNumberOfLoadedHashes()
    {
        var hashes = Enumerable.Range(0, 100)
            .Select(i => i.ToString("x64"))
            .ToList();
        WriteHashes(_dbPath, hashes);
        var db = new HashDatabase(_dbPath);
        Assert.Equal(100, db.Count);
    }

    private static void WriteHashes(string path, IEnumerable<string> hashes)
    {
        File.WriteAllLines(path, hashes.Select(h => h.ToLower()));
    }

    public void Dispose() => File.Delete(_dbPath);
}
