rule SUSP_PowerShell_EncodedCommand
{
    meta:
        author = "Turki Almalki"
        date = "2026-07-17"
        description = "Script or document invoking PowerShell with an encoded command flag"
        reference = "https://turkisecurity.com/posts/detecting-encoded-powershell/"

    strings:
        $ps = "powershell" ascii wide nocase
        $enc1 = "-EncodedCommand" ascii wide nocase
        $enc2 = "-enc " ascii wide nocase
        $enc3 = "/enc " ascii wide nocase

    condition:
        filesize < 2MB and $ps and any of ($enc*)
}
