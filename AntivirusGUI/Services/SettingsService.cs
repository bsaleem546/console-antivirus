using AntivirusGUI.Database;
using AntivirusGUI.Database.Entities;
using Microsoft.EntityFrameworkCore;

namespace AntivirusGUI.Services;

public class SettingsService(IDbContextFactory<AppDbContext> factory) : ISettingsService
{
    public async Task<string> GetAsync(string key, string defaultValue = "")
    {
        await using var db = await factory.CreateDbContextAsync();
        var entry = await db.Settings.FindAsync(key);
        return entry?.Value ?? defaultValue;
    }

    public async Task SetAsync(string key, string value)
    {
        await using var db = await factory.CreateDbContextAsync();
        var entry = await db.Settings.FindAsync(key);
        if (entry is null)
            db.Settings.Add(new SettingsEntry { Key = key, Value = value, UpdatedAt = DateTime.UtcNow });
        else
        {
            entry.Value = value;
            entry.UpdatedAt = DateTime.UtcNow;
        }
        await db.SaveChangesAsync();
    }
}
