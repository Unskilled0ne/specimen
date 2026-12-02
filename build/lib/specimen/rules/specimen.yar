/*
 * Specimen triage rules for payloads dropped on SSH/Telnet honeypots.
 * Family rules require several independent artefacts; capability rules describe
 * what a sample can do and are meant to be read together with sandbox behaviour.
 * Every rule has a positive and a negative test in tests/test_yara.py.
 */

rule Specimen_IoT_Bot_Mirai_Like
{
    meta:
        description = "ELF with the watchdog, process-killer and attack-vector artefacts of Mirai-derived bots"
        family = "Mirai"
        mitre = "T1498,T1489"
        reference = "https://github.com/jgamblin/Mirai-Source-Code"
    strings:
        $wd1 = "/dev/watchdog" ascii
        $wd2 = "/dev/misc/watchdog" ascii
        $proc = "/proc/net/tcp" ascii
        $vse = "TSource Engine Query" ascii
        $route = "/proc/net/route" ascii
        $busybox = "/bin/busybox" ascii
        $scan = "enable\x00system\x00shell\x00sh" ascii
    condition:
        uint32(0) == 0x464c457f and any of ($wd*) and 2 of ($proc, $vse, $route, $busybox, $scan)
}

rule Specimen_IoT_Bot_Gafgyt_Like
{
    meta:
        description = "ELF with BASHLITE/Gafgyt command-and-control verbs"
        family = "Gafgyt"
        mitre = "T1498,T1071"
    strings:
        $c1 = "KILLATTK" ascii
        $c2 = "LOLNOGTFO" ascii
        $c3 = "HTTPFLOOD" ascii
        $c4 = "STDHEX" ascii
        $c5 = "!* SCANNER" ascii
        $c6 = "gayfgt" ascii nocase
        $c7 = "PROBING" ascii
    condition:
        uint32(0) == 0x464c457f and 3 of them
}

rule Specimen_CoinMiner_XMRig
{
    meta:
        description = "XMRig or a repackaged Monero miner"
        family = "XMRig"
        mitre = "T1496"
    strings:
        $s1 = "stratum+tcp://" ascii
        $s2 = "stratum+ssl://" ascii
        $s3 = "--donate-level" ascii
        $s4 = "randomx" ascii nocase
        $s5 = "xmrig" ascii nocase
        $s6 = "cryptonight" ascii nocase
        $wallet = /4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}/
    condition:
        (any of ($s1, $s2) and 1 of ($s3, $s4, $s5, $s6)) or ($wallet and 2 of ($s*))
}

rule Specimen_Packed_UPX_ELF
{
    meta:
        description = "ELF compressed with UPX, common for IoT bots to shrink and hide strings"
        capability = "packing"
        mitre = "T1027.002"
    strings:
        $upx = "UPX!" ascii
    condition:
        uint32(0) == 0x464c457f and #upx >= 1
}

rule Specimen_Dropper_Multi_Arch_Shell
{
    meta:
        description = "Shell loader that fetches the same payload for many CPU architectures (Mirai-style loader)"
        capability = "dropper"
        mitre = "T1105,T1059.004"
    strings:
        $dl1 = "wget " ascii
        $dl2 = "curl " ascii
        $dl3 = "tftp " ascii
        $dl4 = "ftpget " ascii
        $exec = /chmod (777|\+x|755)/ ascii
        $a1 = /[.\/ ](x86|i686)\b/ ascii
        $a2 = /[.\/ ]arm[4-7]?\b/ ascii
        $a3 = /[.\/ ]mips\b/ ascii
        $a4 = /[.\/ ]mpsl\b/ ascii
        $a5 = /[.\/ ]ppc\b/ ascii
        $a6 = /[.\/ ]m68k\b/ ascii
        $a7 = /[.\/ ]sh4\b/ ascii
    condition:
        uint32(0) != 0x464c457f and filesize < 200KB and any of ($dl*) and $exec and 4 of ($a*)
}

rule Specimen_SSH_Key_Implant
{
    meta:
        description = "Script that appends an attacker SSH key to authorized_keys"
        capability = "persistence"
        mitre = "T1098.004"
    strings:
        $ak = "authorized_keys" ascii
        $key = /ssh-(rsa|ed25519|dss) AAAA[0-9A-Za-z+\/]{30,}/ ascii
        $append = ">>" ascii
    condition:
        uint32(0) != 0x464c457f and all of them
}

rule Specimen_Cron_Persistence_Script
{
    meta:
        description = "Script that installs a cron job which re-downloads a payload"
        capability = "persistence"
        mitre = "T1053.003,T1105"
    strings:
        $cron1 = "/etc/cron" ascii
        $cron2 = "crontab" ascii
        $cron3 = "/var/spool/cron" ascii
        $dl = /(wget|curl)[^\n]{0,80}(https?|ftp):\/\// ascii
        $sched = /(\*|[0-9]+) (\*|[0-9]+) \* \* \*/ ascii
    condition:
        uint32(0) != 0x464c457f and any of ($cron*) and $dl and $sched
}

rule Specimen_Anti_Forensics_Script
{
    meta:
        description = "Script that clears history, flushes the firewall or makes files immutable"
        capability = "defense-evasion"
        mitre = "T1070.003,T1562.004,T1222.002"
    strings:
        $h1 = "history -c" ascii
        $h2 = "unset HISTFILE" ascii
        $h3 = ".bash_history" ascii
        $f1 = "iptables -F" ascii
        $f2 = "ufw disable" ascii
        $i1 = "chattr +i" ascii
        $i2 = "chattr -i" ascii
    condition:
        uint32(0) != 0x464c457f and 2 of them
}
