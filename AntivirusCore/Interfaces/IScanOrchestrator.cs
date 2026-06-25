using AntivirusCore.Models;

namespace AntivirusCore.Interfaces;

public interface IScanOrchestrator
{
    Task<ScanResult> QuickScanAsync(IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> FullScanAsync(IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> CustomScanAsync(string path, IProgress<string> progress, CancellationToken ct = default);
    Task<ScanResult> InfostealerScanAsync(IProgress<string> progress, CancellationToken ct = default);
}
