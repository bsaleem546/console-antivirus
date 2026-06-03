using System.CommandLine;

// Full DI wiring added in Task 11 once all services exist
var root = new RootCommand("Antivirus — terminal-based malware and disk health scanner");
await root.InvokeAsync(args);
