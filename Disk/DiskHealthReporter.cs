using Antivirus.Models;

namespace Antivirus.Disk;

public interface IDiskHealthReporter
{
    Task<DiskHealthReport> GenerateReportAsync(string? driveLetter = null, CancellationToken ct = default);
}

public sealed class DiskHealthReporter : IDiskHealthReporter
{
    private readonly ISmartReader _smart;
    private readonly IChkdskRunner _chkdsk;

    public DiskHealthReporter(ISmartReader smart, IChkdskRunner chkdsk)
    {
        _smart = smart;
        _chkdsk = chkdsk;
    }

    public async Task<DiskHealthReport> GenerateReportAsync(string? driveLetter = null, CancellationToken ct = default)
    {
        var smartReports = _smart.ReadAll();
        var drives = driveLetter is not null
            ? smartReports.Where(r => r.DriveLetter.StartsWith(driveLetter, StringComparison.OrdinalIgnoreCase)).ToList()
            : smartReports.ToList();

        var enriched = new List<DriveHealthReport>();
        foreach (var drive in drives)
        {
            var (badSectors, output) = await _chkdsk.RunAsync(drive.DriveLetter, ct);
            var status = badSectors > 0 ? DiskStatus.Critical : drive.Status;
            enriched.Add(drive with { BadSectorCount = badSectors, ChkdskOutput = output, Status = status });
        }

        return new DiskHealthReport(enriched);
    }
}
