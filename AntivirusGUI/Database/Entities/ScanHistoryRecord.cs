namespace AntivirusGUI.Database.Entities;

public class ScanHistoryRecord
{
    public int Id { get; set; }
    public string ScanType { get; set; } = string.Empty;
    public DateTime StartedAt { get; set; }
    public DateTime FinishedAt { get; set; }
    public long FilesScanned { get; set; }
    public int ThreatCount { get; set; }
    public int WarningCount { get; set; }
    public int ErrorCount { get; set; }
}
