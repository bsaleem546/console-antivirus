rule SuspiciousCmd
{
    meta:
        description = "Command shell spawning with suspicious flags"
        severity = "medium"
    strings:
        $s1 = "cmd.exe /c" nocase
        $s2 = "powershell -enc" nocase
        $s3 = "powershell -w hidden" nocase
    condition:
        any of them
}

rule EmbeddedExecutable
{
    meta:
        description = "Non-executable file containing PE header"
        severity = "high"
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe
}

rule RansomwareStrings
{
    meta:
        description = "Common ransomware indicator strings"
        severity = "critical"
    strings:
        $r1 = "Your files have been encrypted" nocase
        $r2 = "bitcoin" nocase
        $r3 = "decrypt" nocase
        $r4 = ".onion" nocase
    condition:
        2 of them
}

rule SuspiciousAutoRun
{
    meta:
        description = "Registry persistence via autorun keys"
        severity = "medium"
    strings:
        $k1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $k2 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" nocase
    condition:
        any of them
}
