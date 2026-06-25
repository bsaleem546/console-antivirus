using AntivirusGUI.ViewModels;
using Microsoft.Extensions.DependencyInjection;

namespace AntivirusGUI.Services;

public class NavigationService(IServiceProvider services) : INavigationService
{
    private object? _currentView;
    public object? CurrentView => _currentView;
    public event Action? CurrentViewChanged;

    public void Navigate(string key)
    {
        _currentView = key switch
        {
            "dashboard"  => services.GetRequiredService<DashboardViewModel>(),
            "scan"       => services.GetRequiredService<ScanViewModel>(),
            "quarantine" => services.GetRequiredService<QuarantineViewModel>(),
            "processes"  => services.GetRequiredService<ProcessMonitorViewModel>(),
            "health"     => services.GetRequiredService<SystemHealthViewModel>(),
            "settings"   => services.GetRequiredService<SettingsViewModel>(),
            _            => _currentView
        };
        CurrentViewChanged?.Invoke();
    }
}
