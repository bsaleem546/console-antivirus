namespace AntivirusGUI.Models;

public class HealthMetric
{
    public double CpuPercent { get; init; }
    public long UsedRamMb { get; init; }
    public long TotalRamMb { get; init; }
    public double RamPercent => TotalRamMb > 0 ? (double)UsedRamMb / TotalRamMb * 100 : 0;
    public int DiskHealthScore { get; init; }
    public int OverallScore { get; init; }
}
