using AntivirusCore.Models;
using System.Management;

namespace Antivirus.Disk;

public interface ISmartReader
{
    IReadOnlyList<DriveHealthReport> ReadAll();
}

public sealed class SmartReader : ISmartReader
{
    public IReadOnlyList<DriveHealthReport> ReadAll()
    {
        var reports = new List<DriveHealthReport>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT * FROM Win32_DiskDrive");
            foreach (ManagementObject drive in searcher.Get())
            {
                var model = drive["Model"]?.ToString() ?? "Unknown";
                var deviceId = drive["DeviceID"]?.ToString() ?? "";
                var attrs = ReadSmartAttributes(deviceId);
                var status = DetermineStatus(attrs);
                var driveLetter = GetDriveLetter(deviceId);
                reports.Add(new DriveHealthReport(driveLetter, model, status, attrs, 0, null));
            }
        }
        catch { }
        return reports;
    }

    private static IReadOnlyList<SmartAttribute> ReadSmartAttributes(string deviceId)
    {
        var attrs = new List<SmartAttribute>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT * FROM MSStorageDriver_FailurePredictData WHERE InstanceName LIKE '%{EscapeWmi(deviceId)}%'");
        }
        catch { }
        return attrs;
    }

    private static DiskStatus DetermineStatus(IReadOnlyList<SmartAttribute> attrs)
    {
        if (attrs.Any(a => !a.IsOk && a.Name is "Reallocated_Sector_Ct" or "Current_Pending_Sector"))
            return DiskStatus.Critical;
        if (attrs.Any(a => !a.IsOk))
            return DiskStatus.Warning;
        return attrs.Count == 0 ? DiskStatus.Unknown : DiskStatus.Healthy;
    }

    private static string GetDriveLetter(string deviceId)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"ASSOCIATORS OF {{Win32_DiskDrive.DeviceID='{EscapeWmi(deviceId)}'}} WHERE AssocClass=Win32_DiskDriveToDiskPartition");
            foreach (ManagementObject partition in searcher.Get())
            {
                using var partSearcher = new ManagementObjectSearcher(
                    $"ASSOCIATORS OF {{Win32_DiskPartition.DeviceID='{partition["DeviceID"]}'}} WHERE AssocClass=Win32_LogicalDiskToPartition");
                foreach (ManagementObject disk in partSearcher.Get())
                    return disk["DeviceID"]?.ToString() ?? "?:";
            }
        }
        catch { }
        return "?:";
    }

    private static string EscapeWmi(string s) => s.Replace("\\", "\\\\").Replace("'", "\\'");
}
