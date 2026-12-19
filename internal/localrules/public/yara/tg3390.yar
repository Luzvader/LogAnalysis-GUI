// https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/yara/apt_threatgroup_3390.yar#L204-L323
// Detection Rule License (DRL) 1.1 https://github.com/Neo23x0/signature-base/blob/a64d7083c60480dac8771b5b8ed3f156c193d93c/LICENSE
// LogAnalysis, variante de ThreatGroup3390_C2. Solo dominios DNS de 2015 (sin IP ni correos). Se omite la cabecera PE y se usa nocase fullword.

rule FW_ThreatGroup3390_C2 {
   meta:
      description = "Threat Group 3390 APT - C2 Server"
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "Florian Roth (Nextron Systems)"
      reference = "http://snip.ly/giNB"
      date = "2015-08-06"
      score = 60
      upstream_id = "232b5052-e349-55f1-bd7e-1afc5d35abe4"
   strings:
      $s1 = "api.apigmail.com" nocase fullword
      $s2 = "apigmail.com" nocase fullword
      $s3 = "backup.darkhero.org" nocase fullword
      $s4 = "bel.updatawindows.com" nocase fullword
      $s5 = "binary.update-onlines.org" nocase fullword
      $s6 = "blackcmd.com" nocase fullword
      $s7 = "castle.blackcmd.com" nocase fullword
      $s8 = "ctcb.blackcmd.com" nocase fullword
      $s9 = "darkhero.org" nocase fullword
      $s10 = "dav.local-test.com" nocase fullword
      $s11 = "test.local-test.com" nocase fullword
      $s12 = "dev.local-test.com" nocase fullword
      $s13 = "ocean.local-test.com" nocase fullword
      $s14 = "ga.blackcmd.com" nocase fullword
      $s15 = "helpdesk.blackcmd.com" nocase fullword
      $s16 = "helpdesk.csc-na.com" nocase fullword
      $s17 = "helpdesk.hotmail-onlines.com" nocase fullword
      $s18 = "helpdesk.lnip.org" nocase fullword
      $s19 = "hotmail-onlines.com" nocase fullword
      $s20 = "jobs.hotmail-onlines.com" nocase fullword
      $s21 = "justufogame.com" nocase fullword
      $s22 = "lnip.org" nocase fullword
      $s23 = "local-test.com" nocase fullword
      $s24 = "login.hansoftupdate.com" nocase fullword
      $s25 = "long.update-onlines.org" nocase fullword
      $s26 = "longlong.update-onlines.org" nocase fullword
      $s27 = "longshadow.dyndns.org" nocase fullword
      $s28 = "longshadow.update-onlines.org" nocase fullword
      $s29 = "longykcai.update-onlines.org" nocase fullword
      $s30 = "lostself.update-onlines.org" nocase fullword
      $s31 = "mac.navydocument.com" nocase fullword
      $s32 = "mail.csc-na.com" nocase fullword
      $s33 = "mantech.updatawindows.com" nocase fullword
      $s34 = "micr0soft.org" nocase fullword
      $s35 = "microsoft-outlook.org" nocase fullword
      $s36 = "mtc.navydocument.com" nocase fullword
      $s37 = "navydocument.com" nocase fullword
      $s38 = "mtc.update-onlines.org" nocase fullword
      $s39 = "news.hotmail-onlines.com" nocase fullword
      $s40 = "oac.3322.org" nocase fullword
      $s41 = "ocean.apigmail.com" nocase fullword
      $s42 = "pchomeserver.com" nocase fullword
      $s43 = "registre.organiccrap.com" nocase fullword
      $s44 = "security.pomsys.org" nocase fullword
      $s45 = "services.darkhero.org" nocase fullword
      $s46 = "sgl.updatawindows.com" nocase fullword
      $s47 = "shadow.update-onlines.org" nocase fullword
      $s48 = "sonoco.blackcmd.com" nocase fullword
      $s49 = "test.logmastre.com" nocase fullword
      $s50 = "up.gtalklite.com" nocase fullword
      $s51 = "updatawindows.com" nocase fullword
      $s52 = "update-onlines.org" nocase fullword
      $s53 = "update.deepsoftupdate.com" nocase fullword
      $s54 = "update.hancominc.com" nocase fullword
      $s55 = "update.micr0soft.org" nocase fullword
      $s56 = "update.pchomeserver.com" nocase fullword
      $s57 = "urs.blackcmd.com" nocase fullword
      $s58 = "wang.darkhero.org" nocase fullword
      $s59 = "webs.local-test.com" nocase fullword
      $s60 = "word.apigmail.com" nocase fullword
      $s61 = "wordpress.blackcmd.com" nocase fullword
      $s62 = "working.blackcmd.com" nocase fullword
      $s63 = "working.darkhero.org" nocase fullword
      $s64 = "working.hotmail-onlines.com" nocase fullword
      $s65 = "www.trendmicro-update.org" nocase fullword
      $s66 = "www.update-onlines.org" nocase fullword
      $s67 = "x.apigmail.com" nocase fullword
      $s68 = "ykcai.update-onlines.org" nocase fullword
      $s69 = "ykcailostself.dyndns-free.com" nocase fullword
      $s70 = "ykcainobody.dyndns.org" nocase fullword
      $s71 = "zj.blackcmd.com" nocase fullword
      $s72 = "laxness-lab.com" nocase fullword
      $s73 = "google-ana1ytics.com" nocase fullword
      $s74 = "www.google-ana1ytics.com" nocase fullword
      $s75 = "ftp.google-ana1ytics.com" nocase fullword
      $s76 = "hotmailcontact.net" nocase fullword
   condition:
      1 of them
}
