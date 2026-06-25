using AntivirusCore.Interfaces;
using AntivirusGUI.Models;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace AntivirusGUI.Services;

public class SystemHealthService(IDiskHealthReporter diskReporter) : ISystemHealthService
{
    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll")]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

    public async Task<HealthMetric> GetMetricsAsync()
    {
        var cpuPercent = await GetCpuPercentAsync();
        var (usedRam, totalRam) = GetRamMb();
        var diskScore = await GetDiskScoreAsync();
        var ramFreePercent = totalRam > 0 ? (double)(totalRam - usedRam) / totalRam * 100 : 50;
        var overall = (int)((100 - cpuPercent) * 0.3 + ramFreePercent * 0.3 + diskScore * 0.4);
        return new HealthMetric
        {
            CpuPercent = cpuPercent,
            UsedRamMb = usedRam,
            TotalRamMb = totalRam,
            DiskHealthScore = diskScore,
            OverallScore = Math.Clamp(overall, 0, 100)
        };
    }

    private static async Task<double> GetCpuPercentAsync()
    {
        try
        {
            using var counter = new PerformanceCounter("Processor", "% Processor Time", "_Total");
            counter.NextValue();
            await Task.Delay(500);
            return Math.Round(counter.NextValue(), 1);
        }
        catch { return 0; }
    }

    private static (long used, long total) GetRamMb()
    {
        var status = new MemoryStatusEx { dwLength = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        if (!GlobalMemoryStatusEx(ref status)) return (0, 0);
        var total = (long)(status.ullTotalPhys / 1024 / 1024);
        var avail = (long)(status.ullAvailPhys / 1024 / 1024);
        return (total - avail, total);
    }

    private async Task<int> GetDiskScoreAsync()
    {
        try
        {
            var report = await diskReporter.GenerateReportAsync();
            if (report.Drives.Count == 0) return 80;
            return (int)report.Drives.Average(d => d.Status == AntivirusCore.Models.DiskStatus.Healthy ? 100 :
                                                    d.Status == AntivirusCore.Models.DiskStatus.Warning ? 60 : 30);
        }
        catch { return 80; }
    }
}
