namespace AntivirusCore.Models;

public record QuarantineEntry(
    string Id,
    string OriginalPath,
    string QuarantinePath,
    string ThreatName,
    string Sha256,
    DateTime QuarantinedAt
);
