using AntivirusGUI.Models;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using System.Windows.Threading;

namespace AntivirusGUI.ViewModels;

public partial class ProcessMonitorViewModel : ObservableObject
{
    private readonly IProcessMonitorService _service;
    private readonly DispatcherTimer _timer;

    public ObservableCollection<ProcessEntry> Processes { get; } = [];
    [ObservableProperty] private bool _isLoading;

    public ProcessMonitorViewModel(IProcessMonitorService service)
    {
        _service = service;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        _timer.Start();
        _ = RefreshAsync();
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        IsLoading = true;
        var list = await _service.GetProcessesAsync();
        Processes.Clear();
        foreach (var p in list) Processes.Add(p);
        IsLoading = false;
    }

    [RelayCommand]
    private void KillProcess(ProcessEntry entry)
    {
        _service.KillProcess(entry.Pid);
        Processes.Remove(entry);
    }
}
