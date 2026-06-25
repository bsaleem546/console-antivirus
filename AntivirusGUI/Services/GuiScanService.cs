using AntivirusCore.Interfaces;
using AntivirusCore.Models;

namespace AntivirusGUI.Services;

public class GuiScanService(IScanOrchestrator orchestrator) : IGuiScanService
{
    public Task<ScanResult> StartScanAsync(string scanType, string? customPath, IProgress<string> progress, CancellationToken ct = default) =>
        scanType switch
        {
            "Quick"  => orchestrator.QuickScanAsync(progress, ct),
            "Full"   => orchestrator.FullScanAsync(progress, ct),
            "Custom" => orchestrator.CustomScanAsync(
                customPath ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), progress, ct),
            _        => orchestrator.QuickScanAsync(progress, ct)
        };
}
