using AntivirusGUI.ViewModels;
using System.Windows;

namespace AntivirusGUI;

public partial class MainWindow : Window
{
    public MainWindow(MainViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
    }
}
