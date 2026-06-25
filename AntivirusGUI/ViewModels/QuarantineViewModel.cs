using AntivirusCore.Models;
using AntivirusGUI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;

namespace AntivirusGUI.ViewModels;

public partial class QuarantineViewModel : ObservableObject
{
    private readonly IGuiQuarantineService _service;

    public ObservableCollection<QuarantineEntry> Entries { get; } = [];
    [ObservableProperty] private bool _isLoading;

    public QuarantineViewModel(IGuiQuarantineService service)
    {
        _service = service;
        _ = LoadCommand.ExecuteAsync(null);
    }

    [RelayCommand]
    private async Task LoadAsync()
    {
        IsLoading = true;
        var entries = await _service.ListAsync();
        Entries.Clear();
        foreach (var e in entries) Entries.Add(e);
        IsLoading = false;
    }

    [RelayCommand]
    private async Task DeleteAsync(QuarantineEntry entry)
    {
        if (await _service.DeleteAsync(entry.Id)) Entries.Remove(entry);
    }

    [RelayCommand]
    private async Task RestoreAsync(QuarantineEntry entry)
    {
        if (await _service.RestoreAsync(entry.Id)) Entries.Remove(entry);
    }
}
