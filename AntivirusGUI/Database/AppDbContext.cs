using AntivirusGUI.Database.Entities;
using Microsoft.EntityFrameworkCore;

namespace AntivirusGUI.Database;

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<ScanHistoryRecord> ScanHistory => Set<ScanHistoryRecord>();
    public DbSet<SettingsEntry> Settings => Set<SettingsEntry>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<SettingsEntry>().HasKey(e => e.Key);
    }
}
