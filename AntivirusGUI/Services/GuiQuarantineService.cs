using AntivirusCore.Interfaces;
using AntivirusCore.Models;

namespace AntivirusGUI.Services;

public class GuiQuarantineService(IQuarantineManager manager) : IGuiQuarantineService
{
    public Task<IReadOnlyList<QuarantineEntry>> ListAsync() => manager.ListAsync();
    public Task<bool> RestoreAsync(string id) => manager.RestoreAsync(id);
    public Task<bool> DeleteAsync(string id) => manager.DeleteAsync(id);
}
