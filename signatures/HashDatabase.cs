namespace Antivirus.Signatures;

public interface IHashDatabase
{
    bool Contains(string sha256Hex);
    int Count { get; }
}

public sealed class HashDatabase : IHashDatabase
{
    private readonly HashSet<string> _hashes;

    public HashDatabase(string dbPath)
    {
        _hashes = [];
        if (!File.Exists(dbPath)) return;
        foreach (var line in File.ReadLines(dbPath))
        {
            var trimmed = line.Trim().ToLowerInvariant();
            if (trimmed.Length == 64)
                _hashes.Add(trimmed);
        }
    }

    public bool Contains(string sha256Hex) =>
        _hashes.Contains(sha256Hex.ToLowerInvariant());

    public int Count => _hashes.Count;
}
