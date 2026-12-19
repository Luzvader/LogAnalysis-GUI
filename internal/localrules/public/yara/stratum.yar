// https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/yara/pua_cryptocoin_miner.yar#L2-L18
// Detection Rule License (DRL) 1.1 https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/LICENSE
// LogAnalysis, variante de CoinMiner_Strings. Solo URI Stratum TCP/UDP con nocase. Sin etiquetas de fichero. El límite de 3000 KB se expresa en bytes.

rule FW_CoinMiner_Strings {
   meta:
      description = "Stratum TCP/UDP URI in a log event"
      author = "Florian Roth (Nextron Systems)"
      score = 60
      reference = "https://minergate.com/faq/what-pool-address"
      date = "2018-01-04"
      modified = "2021-10-26"
      nodeepdive = 1
      upstream_id = "ac045f83-5f32-57a9-8011-99a2658a0e05"
   strings:
      $sa1 = "stratum+tcp://" ascii nocase
      $sa2 = "stratum+udp://" ascii nocase
   condition:
      filesize < 3072000 and 1 of them
}
