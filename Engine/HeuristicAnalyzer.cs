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

    public IReadOnlyList<string> Analyze(string filePath)
    {
        var warnings = new List<string>();
        if (!File.Exists(filePath)) return warnings;

        try
        {
            var info = new FileInfo(filePath);
            if (info.Length == 0 || info.Length > 512L * 1024 * 1024) return warnings;

            var bytes = File.ReadAllBytes(filePath);

            CheckExtensionMismatch(filePath, bytes, warnings);
            CheckEntropy(filePath, bytes, warnings);
            CheckSuspiciousStrings(bytes, warnings);
        }
        catch { }

        return warnings;
    }

    private static void CheckExtensionMismatch(string filePath, byte[] bytes, List<string> warnings)
    {
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        if (ExecutableExtensions.Contains(ext)) return;
        if (bytes.Length >= 2 && bytes[0] == PeHeader[0] && bytes[1] == PeHeader[1])
            warnings.Add("PE header found in non-executable file (extension mismatch)");
    }

    private static void CheckEntropy(string filePath, byte[] bytes, List<string> warnings)
    {
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        if (!ExecutableExtensions.Contains(ext)) return;

        var entropy = CalculateShannonEntropy(bytes);
        if (entropy > 7.2)
            warnings.Add($"High entropy ({entropy:F2}) — possibly packed or encrypted");
    }

    private static void CheckSuspiciousStrings(byte[] bytes, List<string> warnings)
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
