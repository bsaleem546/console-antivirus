using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Windows;

namespace AntivirusGUI.ViewModels;

public partial class SettingsViewModel : ObservableObject
{
    private readonly ISettingsService _settings;

    [ObservableProperty] private string _selectedTheme = "Dark";
    [ObservableProperty] private int _scanParallelism = 4;
    [ObservableProperty] private bool _toastOnScanComplete = true;
    [ObservableProperty] private bool _soundOnThreat = false;

    public string[] Themes { get; } = ["Dark", "Light"];

    public SettingsViewModel(ISettingsService settings)
    {
        _settings = settings;
        _ = LoadCommand.ExecuteAsync(null);
    }

    [RelayCommand]
    private async Task LoadAsync()
    {
        SelectedTheme = await _settings.GetAsync("theme", "Dark");
        ScanParallelism = int.TryParse(await _settings.GetAsync("parallelism", "4"), out var p) ? p : 4;
        ToastOnScanComplete = (await _settings.GetAsync("toastOnScan", "true")) == "true";
        SoundOnThreat = (await _settings.GetAsync("soundOnThreat", "false")) == "true";
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        await _settings.SetAsync("theme", SelectedTheme);
        await _settings.SetAsync("parallelism", ScanParallelism.ToString());
        await _settings.SetAsync("toastOnScan", ToastOnScanComplete.ToString().ToLower());
        await _settings.SetAsync("soundOnThreat", SoundOnThreat.ToString().ToLower());
        ApplyTheme(SelectedTheme);
    }

    internal void ApplyTheme(string theme)
    {
        var uri = new Uri($"/Themes/{theme}.xaml", UriKind.Relative);
        var dict = new ResourceDictionary { Source = uri };
        if (Application.Current?.Resources?.MergedDictionaries?.Count > 0)
            Application.Current.Resources.MergedDictionaries[0] = dict;
    }
}
