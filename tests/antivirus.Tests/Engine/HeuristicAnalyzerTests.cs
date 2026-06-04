using Antivirus.Engine;
using Antivirus.Models;
using Xunit;

namespace Antivirus.Tests.Engine;

public class HeuristicAnalyzerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

    public HeuristicAnalyzerTests() => Directory.CreateDirectory(_tempDir);

    private string CreateFile(string name, byte[] content)
    {
        var path = Path.Combine(_tempDir, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    [Fact]
    public void Analyze_ReturnsNoWarnings_ForNormalTextFile()
    {
        var path = CreateFile("readme.txt", "Hello, world!"u8.ToArray());
        var analyzer = new HeuristicAnalyzer();
        var warnings = analyzer.Analyze(path);
        Assert.Empty(warnings);
    }

    [Fact]
    public void Analyze_FlagsExtensionMismatch_WhenTxtContainsPeHeader()
    {
        var content = new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00 };
        var path = CreateFile("document.txt", content);
        var analyzer = new HeuristicAnalyzer();
        var warnings = analyzer.Analyze(path);
        Assert.Contains(warnings, w => w.Contains("PE header"));
    }

    [Fact]
    public void Analyze_FlagsHighEntropy_ForCompressedRandomData()
    {
        var rng = new Random(42);
        var data = new byte[4096];
        rng.NextBytes(data);
        var path = CreateFile("setup.exe", data);
        var analyzer = new HeuristicAnalyzer();
        var warnings = analyzer.Analyze(path);
        Assert.Contains(warnings, w => w.Contains("entropy"));
    }

    [Fact]
    public void Analyze_FlagsSuspiciousStrings_WhenPowershellEncoded()
    {
        var content = System.Text.Encoding.UTF8.GetBytes("powershell -enc AABB==");
        var path = CreateFile("run.bat", content);
        var analyzer = new HeuristicAnalyzer();
        var warnings = analyzer.Analyze(path);
        Assert.Contains(warnings, w => w.Contains("suspicious string"));
    }

    public void Dispose() => Directory.Delete(_tempDir, recursive: true);
}
