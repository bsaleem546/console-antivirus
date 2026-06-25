namespace AntivirusGUI.Models;

public enum ProcessRisk { Trusted, Unclassified, Suspicious, Unknown }

public class ProcessEntry
{
    public int Pid { get; init; }
    public string Name { get; init; } = string.Empty;
    public string Path { get; init; } = string.Empty;
    public double CpuPercent { get; set; }
    public long MemoryMb { get; init; }
    public ProcessRisk Risk { get; init; }
}
