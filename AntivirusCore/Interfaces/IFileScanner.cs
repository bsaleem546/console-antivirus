using AntivirusCore.Models;

namespace AntivirusCore.Interfaces;

public interface IFileScanner
{
    Task<ThreatEntry?> ScanFileAsync(string filePath, CancellationToken ct = default);
}
