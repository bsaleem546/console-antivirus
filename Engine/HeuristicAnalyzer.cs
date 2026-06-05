namespace Antivirus.Engine;

public interface IHeuristicAnalyzer
{
    IReadOnlyList<string> Analyze(string filePath);
}

public sealed class HeuristicAnalyzer : IHeuristicAnalyzer
{
    private static readonly byte[] PeHeader = [0x4D, 0x5A];

    private static readonly string[] SuspiciousStrings =
    [
        // Generic launchers
        "powershell -enc", "powershell -w hidden", "cmd.exe /c",
        "regsvr32", "mshta", "wscript", "cscript",
        // Ransomware
        "Your files have been encrypted", "bitcoin", ".onion",
        // Infostealer — exfil channels
        "api.telegram.org/bot", "discord.com/api/webhooks", "discordapp.com/api/webhooks",
        // Infostealer — credential targets
        "Login Data", "wallet.dat", "seed phrase", "private key",
        // Infostealer — known families
        "grabber", "FileGrabber", "PasswordGrabber", "stealer",
        // Infostealer — fingerprinting
        "api.ipify.org", "ip-api.com",
    ];

    private static readonly string[] ExecutableExtensions =
        [".exe", ".dll", ".sys", ".scr", ".com"];

    // Browser-managed read-only paths — strings inside are website content, not malware
    private static readonly string[] BrowserNoisePaths =
    [
        "\\Code Cache\\",
        "\\CacheStorage\\",
        "\\Cache\\Cache_Data\\",
        "\\Shared Dictionary\\cache\\",
        "\\Service Worker\\ScriptCache\\",
        "\\Service Worker\\CacheStorage\\",
        "\\Extensions\\",
        "\\IndexedDB\\",
        "\\Local Storage\\leveldb\\",
    ];

    // Installer temp patterns — legitimate compressed binaries
    private static readonly string[] InstallerTempPatterns =
    [
        "\\Temp\\WinGet\\",
        "\\Temp\\vscode-",
        "\\Temp\\windsurf-",
        "\\Temp\\is-",
        "\\Temp\\WarpSetup",
        ".tmp.node",
        ".tmp",
    ];

    public IReadOnlyList<string> Analyze(string filePath)
    {
        var warnings = new List<string>();
        if (!File.Exists(filePath)) return warnings;

        try
        {
            var info = new FileInfo(filePath);
            if (info.Length == 0 || info.Length > 512L * 1024 * 1024) return warnings;

            var bytes = File.ReadAllBytes(filePath);

            // Skip string checks for browser cache — content is from websites, not local threats
            var isBrowserCache = BrowserNoisePaths.Any(p =>
                filePath.Contains(p, StringComparison.OrdinalIgnoreCase));

            CheckExtensionMismatch(filePath, bytes, warnings, isBrowserCache);
            CheckEntropy(filePath, bytes, warnings);

            if (!isBrowserCache)
                CheckSuspiciousStrings(filePath, bytes, warnings);
        }
        catch { }

        return warnings;
    }

    private static void CheckExtensionMismatch(string filePath, byte[] bytes, List<string> warnings, bool isBrowserCache)
    {
        // Skip PE-mismatch check for browser cache and known installer temp extensions
        if (isBrowserCache) return;
        var isInstallerTemp = InstallerTempPatterns.Any(p =>
            filePath.Contains(p, StringComparison.OrdinalIgnoreCase));
        if (isInstallerTemp) return;

        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        if (ExecutableExtensions.Contains(ext)) return;
        if (bytes.Length >= 2 && bytes[0] == PeHeader[0] && bytes[1] == PeHeader[1])
            warnings.Add("PE header found in non-executable file (extension mismatch)");
    }

    private static void CheckEntropy(string filePath, byte[] bytes, List<string> warnings)
    {
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        if (!ExecutableExtensions.Contains(ext)) return;

        // Skip known legitimate installer locations in Temp
        var isInstallerTemp = InstallerTempPatterns.Any(p =>
            filePath.Contains(p, StringComparison.OrdinalIgnoreCase));
        if (isInstallerTemp) return;

        var entropy = CalculateShannonEntropy(bytes);
        if (entropy > 7.2)
            warnings.Add($"High entropy ({entropy:F2}) — possibly packed or encrypted");
    }

    private static void CheckSuspiciousStrings(string filePath, byte[] bytes, List<string> warnings)
    {
        var text = System.Text.Encoding.UTF8.GetString(bytes);
        foreach (var s in SuspiciousStrings)
        {
            if (text.Contains(s, StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"suspicious string detected: '{s}'");
                return;
            }
        }
    }

    private static double CalculateShannonEntropy(byte[] data)
    {
        if (data.Length == 0) return 0;
        var freq = new int[256];
        foreach (var b in data) freq[b]++;
        double entropy = 0;
        foreach (var f in freq)
        {
            if (f == 0) continue;
            var p = (double)f / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}
