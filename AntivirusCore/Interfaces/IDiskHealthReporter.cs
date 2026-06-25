using AntivirusCore.Models;

namespace AntivirusCore.Interfaces;

public interface IDiskHealthReporter
{
    Task<DiskHealthReport> GenerateReportAsync(string? driveLetter = null, CancellationToken ct = default);
}
