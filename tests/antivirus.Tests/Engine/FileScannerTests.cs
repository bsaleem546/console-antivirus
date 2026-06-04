using Antivirus.Engine;
using Antivirus.Models;
using Antivirus.Signatures;
using Xunit;

namespace Antivirus.Tests.Engine;

public class FileScannerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

    public FileScannerTests() => Directory.CreateDirectory(_tempDir);

    private string CreateFile(string name, string content = "safe content")
    {
        var path = Path.Combine(_tempDir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task ScanFile_ReturnsNull_ForCleanFile()
    {
        var path = CreateFile("clean.txt");
        var hashDb = new FakeHashDatabase(isKnown: false);
        var yara = new FakeYaraEngine([]);
        var heuristic = new HeuristicAnalyzer();
        var scanner = new FileScanner(new SignatureStore(hashDb, yara), heuristic);

        var result = await scanner.ScanFileAsync(path);
        Assert.Null(result);
    }

    [Fact]
    public async Task ScanFile_ReturnsThreat_WhenHashMatches()
    {
        var path = CreateFile("malware.exe", "bad content");
        var hashDb = new FakeHashDatabase(isKnown: true);
        var yara = new FakeYaraEngine([]);
        var heuristic = new HeuristicAnalyzer();
        var scanner = new FileScanner(new SignatureStore(hashDb, yara), heuristic);

        var result = await scanner.ScanFileAsync(path);
        Assert.NotNull(result);
        Assert.Equal(DetectionLayer.Hash, result.DetectedBy);
        Assert.Equal(ThreatSeverity.Critical, result.Severity);
    }

    [Fact]
    public async Task ScanFile_ReturnsThreat_WhenYaraMatches()
    {
        var path = CreateFile("suspect.bat", "powershell -enc AAAA==");
        var hashDb = new FakeHashDatabase(isKnown: false);
        var yara = new FakeYaraEngine(["SuspiciousCmd"]);
        var heuristic = new HeuristicAnalyzer();
        var scanner = new FileScanner(new SignatureStore(hashDb, yara), heuristic);

        var result = await scanner.ScanFileAsync(path);
        Assert.NotNull(result);
        Assert.Equal(DetectionLayer.Yara, result.DetectedBy);
    }

    public void Dispose() => Directory.Delete(_tempDir, recursive: true);
}

file sealed class FakeHashDatabase(bool isKnown) : IHashDatabase
{
    public bool Contains(string sha256Hex) => isKnown;
    public int Count => isKnown ? 1 : 0;
}

file sealed class FakeYaraEngine(IReadOnlyList<string> matches) : IYaraEngine
{
    public IReadOnlyList<string> ScanFile(string filePath) => matches;
    public IReadOnlyList<string> ScanBytes(byte[] data) => matches;
    public void Dispose() { }
}
