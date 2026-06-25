using AntivirusGUI.Database;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.EntityFrameworkCore;

namespace AntivirusGUI.ViewModels;

public enum ProtectionState { Protected, Warning, AtRisk }

public partial class DashboardViewModel : ObservableObject
{
    private readonly IGuiQuarantineService _quarantine;
    private readonly IDbContextFactory<AppDbContext> _factory;

    [ObservableProperty] private ProtectionState _protectionState = ProtectionState.Protected;
    [ObservableProperty] private string _lastScanText = "Never";
    [ObservableProperty] private long _filesScannedTotal;
    [ObservableProperty] private int _quarantineCount;
    [ObservableProperty] private int _totalThreatsFound;

    public DashboardViewModel(IGuiQuarantineService quarantine, IDbContextFactory<AppDbContext> factory)
    {
        _quarantine = quarantine;
        _factory = factory;
        _ = LoadCommand.ExecuteAsync(null);
    }

    [RelayCommand]
    private async Task LoadAsync()
    {
        var entries = await _quarantine.ListAsync();
        QuarantineCount = entries.Count;

        await using var db = await _factory.CreateDbContextAsync();
        var lastScan = await db.ScanHistory.OrderByDescending(h => h.FinishedAt).FirstOrDefaultAsync();
        if (lastScan is null)
        {
            LastScanText = "Never";
            ProtectionState = ProtectionState.Warning;
        }
        else
        {
            var age = DateTime.UtcNow - lastScan.FinishedAt;
            LastScanText = age.TotalDays < 1 ? $"{(int)age.TotalHours}h ago" : $"{(int)age.TotalDays}d ago";
            FilesScannedTotal = await db.ScanHistory.SumAsync(h => h.FilesScanned);
            TotalThreatsFound = await db.ScanHistory.SumAsync(h => h.ThreatCount);
            ProtectionState = age.TotalDays > 7 || QuarantineCount > 0 ? ProtectionState.Warning : ProtectionState.Protected;
        }
    }
}
