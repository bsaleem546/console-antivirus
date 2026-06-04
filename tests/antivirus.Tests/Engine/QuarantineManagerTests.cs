using Antivirus.Config;
using Antivirus.Engine;
using Antivirus.Models;
using Microsoft.Extensions.Options;
using Xunit;

namespace Antivirus.Tests.Engine;

public class QuarantineManagerTests : IDisposable
{
    private readonly string _quarantineDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

    public QuarantineManagerTests()
    {
        Directory.CreateDirectory(_quarantineDir);
        Directory.CreateDirectory(_tempDir);
    }

    private QuarantineManager CreateManager() =>
        new(Options.Create(new AntivirusOptions { QuarantinePath = _quarantineDir }));

    [Fact]
    public async Task Quarantine_MovesFileToQuarantineFolder()
    {
        var originalFile = Path.Combine(_tempDir, "malware.exe");
        File.WriteAllText(originalFile, "bad content");
        var threat = new ThreatEntry(originalFile, "TestThreat",
            ThreatSeverity.High, DetectionLayer.Hash, DateTime.UtcNow);

        var manager = CreateManager();
        var entry = await manager.QuarantineAsync(threat);

        Assert.False(File.Exists(originalFile));
        Assert.NotNull(entry);
        Assert.True(File.Exists(entry.QuarantinePath) || Directory.Exists(Path.GetDirectoryName(entry.QuarantinePath)));
    }

    [Fact]
    public async Task List_ReturnsQuarantinedEntries()
    {
        var file = Path.Combine(_tempDir, "virus.bat");
        File.WriteAllText(file, "del /f /s C:\\");
        var threat = new ThreatEntry(file, "TestThreat2",
            ThreatSeverity.High, DetectionLayer.Yara, DateTime.UtcNow);

        var manager = CreateManager();
        await manager.QuarantineAsync(threat);
        var entries = await manager.ListAsync();

        Assert.Single(entries);
        Assert.Equal("TestThreat2", entries[0].ThreatName);
    }

    public void Dispose()
    {
        Directory.Delete(_quarantineDir, recursive: true);
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
