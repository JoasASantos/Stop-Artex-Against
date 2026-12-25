rule SAA_ARTEX_helper_binary
{
    meta:
        description = "ARTEX helper binary (exec-wrap, runner, nmap shim)"
        author = "Stop Artex Against"
        date = "2026-12-25"
    strings:
        $w1 = "usage: artex-exec-wrap" ascii
        $w2 = "__artex-exec-drop" ascii
        $r1 = "artex-worker-" ascii
        $r2 = "artex-egress-" ascii
        $r3 = "artex-proxy-" ascii
        $n1 = "cmd/artex-nmap" ascii
        $go = "Go build" ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf or uint32(0) == 0xbebafeca)
        and $go and (any of ($w*) or 2 of ($r*) or $n1)
}

rule SAA_ARTEX_dropped_script
{
    meta:
        description = "Small script with markers the agent leaves behind"
        author = "Stop Artex Against"
        date = "2026-12-25"
    strings:
        $a = "ARTX_PERSIST_OK" ascii wide
        $b = "ARTEX_WRITE_PROBE" ascii wide
        $c = /ARTEX-PROBE-\d{4}/ ascii wide
        $d = "### ARTX-AGENT" ascii wide
        $e = "X-ARTX-KEY" ascii wide nocase
        $f = "HTTP_X_ARTX_KEY" ascii wide
    condition:
        filesize < 1MB and any of them
}
