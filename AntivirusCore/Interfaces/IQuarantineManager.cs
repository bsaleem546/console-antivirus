using AntivirusCore.Models;

namespace AntivirusCore.Interfaces;

public interface IQuarantineManager
{
    Task<QuarantineEntry?> QuarantineAsync(ThreatEntry threat);
    Task<IReadOnlyList<QuarantineEntry>> ListAsync();
    Task<bool> RestoreAsync(string id);
    Task<bool> DeleteAsync(string id);
}
