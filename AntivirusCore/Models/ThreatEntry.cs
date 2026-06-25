namespace AntivirusCore.Models;

public enum ThreatSeverity { Low, Medium, High, Critical }
public enum DetectionLayer { Hash, Yara, Heuristic }

public record ThreatEntry(
    string FilePath,
    string ThreatName,
    ThreatSeverity Severity,
    DetectionLayer DetectedBy,
    DateTime DetectedAt
);
