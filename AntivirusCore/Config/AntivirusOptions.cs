namespace AntivirusCore.Config;

public class AntivirusOptions
{
    public string QuarantinePath { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Antivirus", "Quarantine");
    public string SignaturesPath { get; set; } = "signatures";
    public string ReportsPath { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Antivirus", "Reports");
    public List<string> ExcludedPaths { get; set; } = [];
    public List<string> ExcludedExtensions { get; set; } = [".lnk", ".url"];
    public int MaxFileSizeMb { get; set; } = 512;
    public int ScanParallelism { get; set; } = 4;
}
