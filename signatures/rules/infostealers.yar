// Infostealer detection rules

rule InfostealerBrowserCredentials
{
    meta:
        description = "Targets browser credential/cookie database paths"
        severity = "critical"
        family = "infostealer"
    strings:
        $b1 = "Login Data" nocase
        $b2 = "Cookies" nocase
        $b3 = "Web Data" nocase
        $b4 = "Local State" nocase
        $p1 = "Chrome\\User Data" nocase
        $p2 = "Firefox\\Profiles" nocase
        $p3 = "Edge\\User Data" nocase
        $p4 = "Opera Software" nocase
        $p5 = "BraveSoftware" nocase
    condition:
        any of ($p*) and any of ($b*)
}

rule InfostealerWalletTheft
{
    meta:
        description = "Targets cryptocurrency wallets"
        severity = "critical"
        family = "infostealer"
    strings:
        $w1 = "wallet.dat" nocase
        $w2 = "Metamask" nocase
        $w3 = "exodus" nocase
        $w4 = "electrum" nocase
        $w5 = "seed phrase" nocase
        $w6 = "private key" nocase
        $w7 = "mnemonic" nocase
        $w8 = "\\Ethereum\\keystore" nocase
    condition:
        2 of them
}

rule InfostealerTelegramExfil
{
    meta:
        description = "Uses Telegram bot API for data exfiltration"
        severity = "critical"
        family = "infostealer"
    strings:
        $t1 = "api.telegram.org/bot" nocase
        $t2 = "sendDocument" nocase
        $t3 = "sendMessage" nocase
        $key = /bot[0-9]{8,10}:[A-Za-z0-9_-]{35}/
    condition:
        $t1 and ($t2 or $t3 or $key)
}

rule InfostealerDiscordExfil
{
    meta:
        description = "Uses Discord webhook for data exfiltration"
        severity = "critical"
        family = "infostealer"
    strings:
        $d1 = "discord.com/api/webhooks" nocase
        $d2 = "discordapp.com/api/webhooks" nocase
    condition:
        any of them
}

rule InfostealerDiscordTokenGrab
{
    meta:
        description = "Reads Discord authentication tokens from disk"
        severity = "critical"
        family = "infostealer"
    strings:
        $t1 = "Discord\\Local Storage\\leveldb" nocase
        $t2 = "discordcanary" nocase
        $t3 = "discordptb" nocase
        $r1 = /[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}/
    condition:
        any of ($t*) or $r1
}

rule InfostealerScreenCapture
{
    meta:
        description = "Screen capture or keylogging capabilities"
        severity = "high"
        family = "infostealer"
    strings:
        $s1 = "GetAsyncKeyState" nocase
        $s2 = "SetWindowsHookEx" nocase
        $s3 = "BitBlt" nocase
        $s4 = "PrintWindow" nocase
        $s5 = "keylogger" nocase
        $s6 = "screenshot" nocase
    condition:
        2 of them
}

rule InfostealerClipboardHijack
{
    meta:
        description = "Clipboard monitoring or hijacking (crypto address swap)"
        severity = "high"
        family = "infostealer"
    strings:
        $c1 = "GetClipboardData" nocase
        $c2 = "SetClipboardData" nocase
        $c3 = "OpenClipboard" nocase
        $r1 = /[13][a-km-zA-HJ-NP-Z1-9]{25,34}/
        $r2 = /0x[0-9a-fA-F]{40}/
    condition:
        ($c1 or $c2) and $c3
}

rule InfostealerRedlineStealer
{
    meta:
        description = "Redline stealer indicators"
        severity = "critical"
        family = "redline"
    strings:
        $r1 = "RecordBreaker" nocase
        $r2 = "Redline" nocase
        $r3 = "grabber" nocase
        $r4 = "FileGrabber" nocase
        $r5 = "PasswordGrabber" nocase
        $c1 = "HKEY_CURRENT_USER\\SOFTWARE\\Redline" nocase
    condition:
        2 of ($r*) or $c1
}

rule InfostealerRaccoonStealer
{
    meta:
        description = "Raccoon stealer indicators"
        severity = "critical"
        family = "raccoon"
    strings:
        $r1 = "raccoon" nocase
        $r2 = "machineId" nocase
        $r3 = "gate.php" nocase
        $r4 = "autofill" nocase
        $ua = "Raccoon" nocase
    condition:
        2 of them
}

rule InfostealerVidarStealer
{
    meta:
        description = "Vidar / Arkei stealer indicators"
        severity = "critical"
        family = "vidar"
    strings:
        $v1 = "vidar" nocase
        $v2 = "arkei" nocase
        $v3 = "Vidar" fullword
        $s1 = "sqlite3.dll" nocase
        $s2 = "nss3.dll" nocase
        $s3 = "softokn3.dll" nocase
        $s4 = "mozglue.dll" nocase
    condition:
        any of ($v*) or (3 of ($s*))
}

rule InfostealerSystemFingerprint
{
    meta:
        description = "System fingerprinting typical of infostealers"
        severity = "medium"
        family = "infostealer"
    strings:
        $f1 = "HWID" nocase
        $f2 = "GetVolumeInformation" nocase
        $f3 = "MachineGuid" nocase
        $f4 = "PROCESSOR_IDENTIFIER" nocase
        $net = "ip-api.com" nocase
        $net2 = "api.ipify.org" nocase
        $net3 = "checkip.amazonaws.com" nocase
    condition:
        2 of ($f*) and any of ($net*)
}
