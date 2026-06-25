namespace AntivirusCore.Models;

public enum DiskStatus { Healthy, Warning, Critical, Unknown }

public record SmartAttribute(string Name, int Value, int Threshold, bool IsOk);

public record DriveHealthReport(
    string DriveLetter,
    string Model,
    DiskStatus Status,
    IReadOnlyList<SmartAttribute> Attributes,
    int BadSectorCount,
    string? ChkdskOutput
);

public record DiskHealthReport(IReadOnlyList<DriveHealthReport> Drives);
