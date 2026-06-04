using Antivirus.Signatures;
using Xunit;

namespace Antivirus.Tests.Signatures;

public class SignatureStoreTests : IDisposable
{
    private readonly string _hashFile = Path.GetTempFileName();
    private readonly string _rulesDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

    public SignatureStoreTests() => Directory.CreateDirectory(_rulesDir);

    [Fact]
    public void IsKnownMalware_ReturnsFalse_ForUnknownHash()
    {
        File.WriteAllText(_hashFile, "");
        var db = new HashDatabase(_hashFile);
        var yara = new YaraEngine(_rulesDir);
        var store = new SignatureStore(db, yara);
        Assert.False(store.IsKnownMalware(new string('a', 64)));
    }

    [Fact]
    public void IsKnownMalware_ReturnsTrue_ForKnownHash()
    {
        var knownHash = new string('b', 64);
        File.WriteAllText(_hashFile, knownHash);
        var db = new HashDatabase(_hashFile);
        var yara = new YaraEngine(_rulesDir);
        var store = new SignatureStore(db, yara);
        Assert.True(store.IsKnownMalware(knownHash));
    }

    [Fact]
    public void MatchYaraRules_ReturnsEmpty_WhenNoRulesLoaded()
    {
        var tempFile = Path.GetTempFileName();
        File.WriteAllText(tempFile, "hello world");
        var db = new HashDatabase(_hashFile);
        var yara = new YaraEngine(_rulesDir);
        var store = new SignatureStore(db, yara);
        var matches = store.MatchYaraRules(tempFile);
        Assert.Empty(matches);
        File.Delete(tempFile);
    }

    public void Dispose()
    {
        File.Delete(_hashFile);
        Directory.Delete(_rulesDir, recursive: true);
    }
}
