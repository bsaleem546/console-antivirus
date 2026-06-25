using AntivirusGUI.Models;

namespace AntivirusGUI.Services;

public interface ISystemHealthService
{
    Task<HealthMetric> GetMetricsAsync();
}
