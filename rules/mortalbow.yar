// Regras próprias do MortalBow. Licença MIT.
// severity: info | low | medium | high | critical

rule MB_Suspeita_Derruba_Antivirus_Por_Driver
{
    meta:
        severity = "high"
        descricao = "Programa que instala um driver e conhece nomes de processos de antivírus de vários fabricantes. Padrão de ferramenta que derruba a proteção usando driver vulnerável (BYOVD)."
    strings:
        $svc_a = "CreateServiceA" ascii
        $svc_w = "CreateServiceW" ascii
        $start = "StartService" ascii
        $ioctl = "DeviceIoControl" ascii
        $av01 = "MsMpEng.exe" ascii wide nocase
        $av02 = "MsSense.exe" ascii wide nocase
        $av03 = "SentinelAgent.exe" ascii wide nocase
        $av04 = "CSFalconService.exe" ascii wide nocase
        $av05 = "ekrn.exe" ascii wide nocase
        $av06 = "avp.exe" ascii wide nocase
        $av07 = "bdservicehost.exe" ascii wide nocase
        $av08 = "SophosHealth.exe" ascii wide nocase
        $av09 = "mbamservice.exe" ascii wide nocase
        $av10 = "AvastSvc.exe" ascii wide nocase
        $av11 = "cyserver.exe" ascii wide nocase
        $av12 = "elastic-endpoint.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 30MB and
        $ioctl and $start and 1 of ($svc_*) and 3 of ($av*)
}

rule MB_Suspeita_Minerador_De_Criptomoeda
{
    meta:
        severity = "medium"
        descricao = "Executável com marcas de minerador de criptomoeda (protocolo stratum, algoritmos e opções típicas do XMRig)."
    strings:
        $s1 = "stratum+tcp://" ascii wide
        $s2 = "stratum+ssl://" ascii wide
        $a1 = "randomx" ascii nocase
        $a2 = "cryptonight" ascii nocase
        $o1 = "--donate-level" ascii
        $o2 = "\"donate-level\"" ascii
        $o3 = "xmrig" ascii nocase
        $o4 = "nicehash" ascii nocase
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and filesize < 60MB and
        1 of ($s*) and 1 of ($a*) and 1 of ($o*)
}
