// https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/yara/yara_mixed_ext_vars.yar#L355-L372
// Detection Rule License (DRL) 1.1 https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/LICENSE
// LogAnalysis, variante de SUSP_ServU_Known_Mal_IP_Jul21_1. Se omite el filtro por nombre de archivo para buscar las cinco IPv4 de 2021 en registros de red.

rule FW_SUSP_ServU_Known_Mal_IP_Jul21_1 {
   meta:
      description = "Detects suspicious IP addresses used in exploitation of ServU services CVE-2021-35211 and reported by Solarwinds"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.solarwinds.com/trust-center/security-advisories/cve-2021-35211#FAQ"
      date = "2021-07-12"
      score = 60
      upstream_id = "118272a7-7ec9-568b-99e0-8cfe97f3f64e"
   strings:
      $xip1 = "98.176.196.89" ascii fullword
      $xip2 = "68.235.178.32" ascii fullword
      $xip3 = "208.113.35.58" ascii fullword
      $xip4 = "144.34.179.162" ascii fullword
      $xip5 = "97.77.97.58" ascii fullword
   condition:
      1 of them
}
