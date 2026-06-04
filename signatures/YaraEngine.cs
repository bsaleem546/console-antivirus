using dnYara;

namespace Antivirus.Signatures;

public interface IYaraEngine : IDisposable
{
    IReadOnlyList<string> ScanFile(string filePath);
    IReadOnlyList<string> ScanBytes(byte[] data);
}

public sealed class YaraEngine : IYaraEngine
{
    private readonly CompiledRules? _rules;

    public YaraEngine(string rulesDirectory)
    {
        if (!Directory.Exists(rulesDirectory)) return;
        var yarFiles = Directory.GetFiles(rulesDirectory, "*.yar", SearchOption.AllDirectories);
        if (yarFiles.Length == 0) return;

        using var compiler = new Compiler();
        foreach (var file in yarFiles)
            compiler.AddRuleFile(file);
        _rules = compiler.Compile();
    }

    public IReadOnlyList<string> ScanFile(string filePath)
    {
        if (_rules is null || !File.Exists(filePath)) return [];
        try
        {
            var scanner = new Scanner();
            var matches = scanner.ScanFile(filePath, _rules);
            return matches.Select(m => m.MatchingRule.Identifier).ToList();
        }
        catch
        {
            return [];
        }
    }

    public IReadOnlyList<string> ScanBytes(byte[] data)
    {
        if (_rules is null) return [];
        try
        {
            var scanner = new Scanner();
            var matches = scanner.ScanMemory(ref data, _rules);
            return matches.Select(m => m.MatchingRule.Identifier).ToList();
        }
        catch
        {
            return [];
        }
    }

    public void Dispose() => _rules?.Dispose();
}
