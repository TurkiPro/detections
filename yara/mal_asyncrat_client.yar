rule MAL_AsyncRAT_Client
{
    meta:
        author      = "Turki Almalki"
        description = "Unpacked AsyncRAT client: encryption salt shared with Quasar RAT, plus strings Quasar does not have"
        date        = "2026-12-24"
        reference   = "https://turkisecurity.com/posts/asyncrat-googleupdate/"
        hash1       = "047789a2bfe09197bc3b8023d0ac23f932fe20d7d4db49cfd3f39a96988348ac"

    strings:
        // same bytes in Quasar RAT
        $salt = { BF EB 1E 56 FB CD 97 3B B2 19 02 24 30 A5 78 43
                  00 3D 56 44 D2 1E 62 B9 D4 F1 80 E7 E6 C3 39 41 }

        $sandbox = "SbieDll.dll" wide
        $install = "timeout 3" wide nocase
        $persist = "/sc onlogon /rl highest" wide nocase

    condition:
        uint16(0) == 0x5A4D and
        filesize < 500KB and
        $salt and
        2 of ($sandbox, $install, $persist)
}