using AntivirusCore.Config;
using AntivirusCore.Models;
using Microsoft.Extensions.Options;

namespace Antivirus.Signatures;

public interface ISignatureStore
{
    bool IsKnownMalware(string sha256Hex);
    IReadOnlyList<string> MatchYaraRules(string filePath);
}

public sealed class SignatureStore : ISignatureStore, IDisposable
{
    private readonly IHashDatabase _hashes;
    private readonly IYaraEngine _yara;

    public SignatureStore(IHashDatabase hashes, IYaraEngine yara)
    {
        _hashes = hashes;
        _yara = yara;
    }

    public bool IsKnownMalware(string sha256Hex) => _hashes.Contains(sha256Hex);

    public IReadOnlyList<string> MatchYaraRules(string filePath) =>
        _yara.ScanFile(filePath);

    public void Dispose() => _yara.Dispose();
}
