using AntivirusCore.Models;
using AntivirusGUI.Database;
using AntivirusGUI.Database.Entities;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.EntityFrameworkCore;
using System.Collections.ObjectModel;
using System.Windows;

namespace AntivirusGUI.ViewModels;

public enum ScanState { Idle, Running, Paused, Completed, Cancelled }

public partial class ScanViewModel : ObservableObject
{
    private readonly IGuiScanService _scanService;
    private readonly IDbContextFactory<AppDbContext> _factory;
    private CancellationTokenSource? _cts;

    [ObservableProperty] private ScanState _state = ScanState.Idle;
    [ObservableProperty] private long _filesScanned;
    [ObservableProperty] private int _threatCount;
    [ObservableProperty] private int _warningCount;
    [ObservableProperty] private string _selectedScanType = "Quick";
    [ObservableProperty] private string? _customPath;
    [ObservableProperty] private ScanResult? _lastResult;

    public ObservableCollection<string> LiveLog { get; } = [];
    public string[] ScanTypes { get; } = ["Quick", "Full", "Custom"];

    public ScanViewModel(IGuiScanService scanService, IDbContextFactory<AppDbContext> factory)
    {
        _scanService = scanService;
        _factory = factory;
    }

    [RelayCommand]
    private async Task StartScanAsync()
    {
        _cts = new CancellationTokenSource();
        State = ScanState.Running;
        FilesScanned = 0; ThreatCount = 0; WarningCount = 0;
        LiveLog.Clear();

        var progress = new Progress<string>(file =>
            Application.Current.Dispatcher.Invoke(() =>
            {
                FilesScanned++;
                if (LiveLog.Count >= 50) LiveLog.RemoveAt(0);
                LiveLog.Add(file);
            }));

        try
        {
            var result = await _scanService.StartScanAsync(SelectedScanType, CustomPath, progress, _cts.Token);
            LastResult = result;
            FilesScanned = result.FilesScanned;
            ThreatCount = result.Threats.Count;
            WarningCount = result.Warnings.Count;
            State = ScanState.Completed;

            await using var db = await _factory.CreateDbContextAsync();
            db.ScanHistory.Add(new ScanHistoryRecord
            {
                ScanType = SelectedScanType,
                StartedAt = result.StartedAt,
                FinishedAt = result.FinishedAt,
                FilesScanned = result.FilesScanned,
                ThreatCount = result.Threats.Count,
                WarningCount = result.Warnings.Count,
                ErrorCount = result.Errors.Count
            });
            await db.SaveChangesAsync();
        }
        catch (OperationCanceledException) { State = ScanState.Cancelled; }
    }

    [RelayCommand]
    private void CancelScan() => _cts?.Cancel();
}
