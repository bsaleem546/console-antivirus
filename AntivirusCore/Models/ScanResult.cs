namespace AntivirusCore.Models;

public record ScanResult(
    DateTime StartedAt,
    DateTime FinishedAt,
    long FilesScanned,
    IReadOnlyList<ThreatEntry> Threats,
    IReadOnlyList<ThreatEntry> Warnings,
    IReadOnlyList<string> Errors
)
{
    public TimeSpan Duration => FinishedAt - StartedAt;
}
