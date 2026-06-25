using AntivirusGUI.Models;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;

namespace AntivirusGUI.ViewModels;

public partial class MainViewModel : ObservableObject
{
    private readonly INavigationService _navigation;

    [ObservableProperty] private object? _currentView;

    public ObservableCollection<NavigationItem> NavigationItems { get; } =
    [
        new() { Key = "dashboard",  Label = "Dashboard",      Icon = "Home" },
        new() { Key = "scan",       Label = "Smart Scan",      Icon = "Search" },
        new() { Key = "quarantine", Label = "Quarantine",      Icon = "Archive" },
        new() { Key = "processes",  Label = "Process Monitor", Icon = "Cpu" },
        new() { Key = "health",     Label = "System Health",   Icon = "Heart" },
        new() { Key = "settings",   Label = "Settings",        Icon = "Settings" },
    ];

    public MainViewModel(INavigationService navigation)
    {
        _navigation = navigation;
        _navigation.CurrentViewChanged += () => CurrentView = _navigation.CurrentView;
        _navigation.Navigate("dashboard");
    }

    [RelayCommand]
    private void Navigate(NavigationItem item) => _navigation.Navigate(item.Key);
}
