using AntivirusGUI.ViewModels;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace AntivirusGUI.Controls;

public partial class ProtectionRing : UserControl, INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    public static readonly DependencyProperty StateProperty =
        DependencyProperty.Register(nameof(State), typeof(ProtectionState), typeof(ProtectionRing),
            new PropertyMetadata(ProtectionState.Protected, OnStateChanged));

    public ProtectionState State
    {
        get => (ProtectionState)GetValue(StateProperty);
        set => SetValue(StateProperty, value);
    }

    public Brush RingColor => State switch
    {
        ProtectionState.Protected => new SolidColorBrush(Color.FromRgb(0x2E, 0xCC, 0x71)),
        ProtectionState.Warning   => new SolidColorBrush(Color.FromRgb(0xF3, 0x9C, 0x12)),
        ProtectionState.AtRisk    => new SolidColorBrush(Color.FromRgb(0xE7, 0x4C, 0x3C)),
        _                         => Brushes.Gray
    };

    public string StatusIcon => State switch
    {
        ProtectionState.Protected => "✅",
        ProtectionState.Warning   => "⚠",
        ProtectionState.AtRisk    => "🚨",
        _                         => "?"
    };

    public string StatusText => State switch
    {
        ProtectionState.Protected => "Protected",
        ProtectionState.Warning   => "Warning",
        ProtectionState.AtRisk    => "At Risk",
        _                         => "Unknown"
    };

    public ProtectionRing() => InitializeComponent();

    private static void OnStateChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not ProtectionRing ring) return;
        ring.Notify(nameof(RingColor));
        ring.Notify(nameof(StatusIcon));
        ring.Notify(nameof(StatusText));
    }

    private void Notify([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
