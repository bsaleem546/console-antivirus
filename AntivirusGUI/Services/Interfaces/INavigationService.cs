namespace AntivirusGUI.Services;

public interface INavigationService
{
    void Navigate(string key);
    object? CurrentView { get; }
    event Action? CurrentViewChanged;
}
