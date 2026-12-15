// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Nicolas Malok
// Ocellane — règles Yara maison, appliquées aux fichiers extraits par Zeek (docs/yara.md).
//
// Conventions (vérifiées par tests/test_yara.py) :
//   sid              3000001-3000999, unique ; repris dans portal/ocellane/attack.py (DETECTIONS)
//   severity         1 haute, 2 moyenne, 3 basse
//   mitre_technique  ID ATT&CK (vide pour un contrôle hors ATT&CK) ; mitre_tactic : nom anglais
// Variables externes fournies par yara-scan : filename, mime_type, source (HTTP, SMB, FTP…).

rule Ocellane_EICAR_Test_File
{
    meta:
        sid = 3000001
        severity = 3
        description = "Fichier de test antivirus EICAR"
        category = "Fichier de test"
        mitre_technique = ""
        mitre_tactic = ""
        author = "Ocellane"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0 or ($eicar and filesize < 1KB)
}

rule Ocellane_PowerShell_Encoded_Command
{
    meta:
        sid = 3000002
        severity = 2
        description = "Commande PowerShell encodée en Base64 dans un fichier transféré"
        category = "Script suspect"
        mitre_technique = "T1059.001"
        mitre_tactic = "Execution"
        author = "Ocellane"
    strings:
        $ps = "powershell" nocase
        $enc1 = /\s-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase
        $hidden = /-w(indowstyle)?\s+hidden/ nocase
        $nop = /-nop(rofile)?\b/ nocase
        $iex = "IEX (New-Object Net.WebClient)" nocase
        $dl = "DownloadString(" nocase
    condition:
        filesize < 5MB and $ps and ($enc1 or ($hidden and $nop) or ($iex) or ($dl and $hidden))
}

rule Ocellane_Office_Macro_AutoExec
{
    meta:
        sid = 3000003
        severity = 2
        description = "Document Office avec macro à exécution automatique et appel système"
        category = "Document malveillant"
        mitre_technique = "T1566.001"
        mitre_tactic = "Initial Access"
        author = "Ocellane"
    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $vba1 = "VBA" wide ascii
        $vba2 = "_VBA_PROJECT" wide ascii
        $auto1 = "AutoOpen" nocase wide ascii
        $auto2 = "Document_Open" nocase wide ascii
        $auto3 = "Workbook_Open" nocase wide ascii
        $auto4 = "Auto_Open" nocase wide ascii
        $exec1 = "WScript.Shell" nocase wide ascii
        $exec2 = "Shell(" nocase wide ascii
        $exec3 = "CreateObject" nocase wide ascii
        $exec4 = "URLDownloadToFile" nocase wide ascii
        $exec5 = "powershell" nocase wide ascii
    condition:
        $ole at 0 and any of ($vba*) and any of ($auto*) and any of ($exec*)
}

rule Ocellane_PDF_Active_Content
{
    meta:
        sid = 3000004
        severity = 2
        description = "PDF qui lance du JavaScript ou une commande à l'ouverture"
        category = "Document malveillant"
        mitre_technique = "T1204.002"
        mitre_tactic = "Execution"
        author = "Ocellane"
    strings:
        $pdf = "%PDF-"
        $open1 = "/OpenAction"
        $open2 = "/AA"
        $js1 = "/JavaScript"
        $js2 = "/JS"
        $launch = "/Launch"
    condition:
        $pdf in (0..1024) and (any of ($open*)) and (any of ($js*) or $launch)
}

rule Ocellane_PHP_Webshell_Generic
{
    meta:
        sid = 3000005
        severity = 1
        description = "Script PHP qui exécute du code reçu dans la requête (webshell)"
        category = "Webshell"
        mitre_technique = "T1505.003"
        mitre_tactic = "Persistence"
        author = "Ocellane"
    strings:
        $php = "<?php" nocase
        $e1 = /(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(base64_decode\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $e2 = /eval\s*\(\s*(gzinflate|str_rot13|base64_decode)\s*\(/ nocase
        $e3 = /preg_replace\s*\(\s*['"].{1,20}\/e['"]/ nocase
    condition:
        filesize < 2MB and $php and any of ($e*)
}

rule Ocellane_HTA_Script_Execution
{
    meta:
        sid = 3000006
        severity = 2
        description = "Application HTA qui lance des commandes (mshta)"
        category = "Script suspect"
        mitre_technique = "T1218.005"
        mitre_tactic = "Defense Evasion"
        author = "Ocellane"
    strings:
        $hta = "<hta:application" nocase
        $x1 = "ActiveXObject" nocase
        $x2 = "WScript.Shell" nocase
        $x3 = ".Run(" nocase
        $x4 = "powershell" nocase
    condition:
        filesize < 5MB and $hta and 2 of ($x*)
}

rule Ocellane_Executable_Double_Extension
{
    meta:
        sid = 3000007
        severity = 2
        description = "Exécutable déguisé en document (double extension)"
        category = "Exécutable déguisé"
        mitre_technique = "T1036.007"
        mitre_tactic = "Defense Evasion"
        author = "Ocellane"
    condition:
        uint16(0) == 0x5A4D and
        filename matches /\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|zip|rar)[ ._-]*\.(exe|scr|com|pif|bat|cmd)$/i
}

rule Ocellane_Linux_Coin_Miner
{
    meta:
        sid = 3000008
        severity = 2
        description = "Binaire ou script de minage de cryptomonnaie"
        category = "Minage"
        mitre_technique = "T1496"
        mitre_tactic = "Impact"
        author = "Ocellane"
    strings:
        $s1 = "stratum+tcp://" ascii
        $s2 = "stratum+ssl://" ascii
        $s3 = "xmrig" nocase ascii
        $s4 = "--donate-level" ascii
        $s5 = "cryptonight" nocase ascii
        $s6 = "randomx" nocase ascii
    condition:
        filesize < 30MB and (any of ($s1, $s2)) and 1 of ($s3, $s4, $s5, $s6)
}

rule Ocellane_Reverse_Shell_Script
{
    meta:
        sid = 3000009
        severity = 1
        description = "Script qui ouvre un shell inversé vers une machine distante"
        category = "Script suspect"
        mitre_technique = "T1059.004"
        mitre_tactic = "Execution"
        author = "Ocellane"
    strings:
        $r1 = /bash\s+-i\s*>&\s*\/dev\/tcp\/[0-9a-zA-Z.\-]+\/\d{1,5}/
        $r2 = /\b(nc|ncat|netcat)\b[^\n]{0,40}\s-e\s+\/bin\/(ba)?sh/
        $r3 = /\/dev\/tcp\/[0-9a-zA-Z.\-]+\/\d{1,5}\s+0>&1/
        $r4 = /socket\.socket\([^\n]{0,200}\bsubprocess\.call\(\[["']\/bin\/(ba)?sh/
        $r5 = "mkfifo /tmp/" ascii
        $r6 = /\|\s*\/bin\/sh\s+-i\s*2>&1\s*\|\s*(nc|ncat)\b/
    condition:
        filesize < 1MB and any of them
}
