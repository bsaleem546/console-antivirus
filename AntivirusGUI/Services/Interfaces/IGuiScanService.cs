using AntivirusCore.Models;

namespace AntivirusGUI.Services;

public interface IGuiScanService
{
    Task<ScanResult> StartScanAsync(string scanType, string? customPath, IProgress<string> progress, CancellationToken ct = default);
}
