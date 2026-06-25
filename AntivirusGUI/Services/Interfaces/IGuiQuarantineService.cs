using AntivirusCore.Models;

namespace AntivirusGUI.Services;

public interface IGuiQuarantineService
{
    Task<IReadOnlyList<QuarantineEntry>> ListAsync();
    Task<bool> RestoreAsync(string id);
    Task<bool> DeleteAsync(string id);
}
