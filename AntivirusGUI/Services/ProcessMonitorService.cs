using AntivirusGUI.Models;
using System.Diagnostics;

namespace AntivirusGUI.Services;

public class ProcessMonitorService : IProcessMonitorService
{
    private Dictionary<int, TimeSpan> _prevCpuTimes = [];
    private DateTime _prevSampleTime = DateTime.UtcNow;

    public Task<IReadOnlyList<ProcessEntry>> GetProcessesAsync()
    {
        var now = DateTime.UtcNow;
        var elapsed = (now - _prevSampleTime).TotalSeconds;
        var processorCount = Environment.ProcessorCount;
        var processes = Process.GetProcesses();
        var newCpuTimes = new Dictionary<int, TimeSpan>();
        var entries = new List<ProcessEntry>();

        foreach (var p in processes)
        {
            try
            {
                var cpuTime = p.TotalProcessorTime;
                newCpuTimes[p.Id] = cpuTime;
                double cpuPercent = 0;
                if (_prevCpuTimes.TryGetValue(p.Id, out var prev) && elapsed > 0)
                    cpuPercent = (cpuTime - prev).TotalSeconds / (elapsed * processorCount) * 100;
                var path = string.Empty;
                try { path = p.MainModule?.FileName ?? string.Empty; } catch { }
                entries.Add(new ProcessEntry
                {
                    Pid = p.Id,
                    Name = p.ProcessName,
                    Path = path,
                    CpuPercent = Math.Round(cpuPercent, 1),
                    MemoryMb = p.WorkingSet64 / 1024 / 1024,
                    Risk = ClassifyRisk(path)
                });
            }
            catch { }
        }

        _prevCpuTimes = newCpuTimes;
        _prevSampleTime = now;
        return Task.FromResult<IReadOnlyList<ProcessEntry>>(
            entries.OrderByDescending(e => e.CpuPercent).ToList());
    }

    public void KillProcess(int pid)
    {
        try { Process.GetProcessById(pid).Kill(); } catch { }
    }

    private static ProcessRisk ClassifyRisk(string path)
    {
        if (string.IsNullOrEmpty(path)) return ProcessRisk.Unknown;
        var lower = path.ToLowerInvariant();
        if (lower.Contains("\\temp\\") || lower.Contains("\\appdata\\local\\temp\\"))
            return ProcessRisk.Suspicious;
        if (lower.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant()))
            return ProcessRisk.Trusted;
        return ProcessRisk.Unclassified;
    }
}
