using AntivirusGUI.Models;

namespace AntivirusGUI.Services;

public interface IProcessMonitorService
{
    Task<IReadOnlyList<ProcessEntry>> GetProcessesAsync();
    void KillProcess(int pid);
}
