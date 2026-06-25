using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using System.Windows.Threading;

namespace AntivirusGUI.ViewModels;

public partial class SystemHealthViewModel : ObservableObject
{
    private readonly ISystemHealthService _service;
    private readonly DispatcherTimer _timer;

    [ObservableProperty] private int _overallScore;
    [ObservableProperty] private double _cpuPercent;
    [ObservableProperty] private string _ramUsage = "Loading...";
    [ObservableProperty] private int _diskHealthScore;

    public SystemHealthViewModel(ISystemHealthService service)
    {
        _service = service;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        _ = RefreshAsync();
        _timer.Start();
    }

    private async Task RefreshAsync()
    {
        var m = await _service.GetMetricsAsync();
        OverallScore = m.OverallScore;
        CpuPercent = m.CpuPercent;
        RamUsage = $"{m.UsedRamMb:N0} MB / {m.TotalRamMb:N0} MB";
        DiskHealthScore = m.DiskHealthScore;
    }
}
