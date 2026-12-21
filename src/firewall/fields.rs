use super::{Event, Fields};
use chrono::{DateTime, FixedOffset, Utc};
use std::net::IpAddr;

pub(super) fn set(fields: &mut Fields, name: &str, value: &str) {
    if !matches!(value, "" | "-") && !fields.contains_key(name) {
        fields.insert(name.into(), value.into());
    }
}

pub fn fold(name: &str) -> String {
    name.to_lowercase()
        .replace(['_', '-', '.', ' ', '/', '@'], "")
}

fn first<'a>(fields: &'a Fields, keys: &str) -> &'a str {
    keys.split_whitespace()
        .filter_map(|k| fields.get(k).map(String::as_str))
        .find(|v| !matches!(*v, "" | "-" | "null"))
        .unwrap_or_default()
}

fn brand(fields: &Fields) -> &'static str {
    let hint = first(fields,"devicevendor vendor observervendor manufacturer devicemodel product deviceproduct observerproduct device").to_lowercase();
    let has = |key: &str| fields.get(key).is_some_and(|s| !s.is_empty());
    if hint.contains("forti")
        || has("devid")
        || has("ftntfgtlogid")
        || (has("logid") && has("vd"))
        || (has("policyid") && has("srcip"))
    {
        "Fortinet"
    } else if hint.contains("palo")
        || hint.contains("pan-os")
        || (has("receivetime")
            && ["serialnumber", "serial", "sourcezone", "generatedtime"]
                .iter()
                .any(|k| has(k)))
    {
        "Palo Alto"
    } else if hint.contains("check point")
        || hint.contains("checkpoint")
        || has("loguid")
        || has("originsicname")
        || (has("ifdir") && (has("orig") || has("origin")))
        || (has("blade") && has("origin"))
    {
        "Check Point"
    } else if hint.contains("watchguard")
        || hint.contains("firebox")
        || (has("procid") && has("msgid"))
        || (has("disposition") && has("sourceinterface") && has("destinationinterface"))
    {
        "WatchGuard"
    } else if hint.contains("sonic")
        || has("fwaction")
        || (has("sn") && (first(fields, "id") == "firewall" || has("fw") && has("m")))
    {
        "SonicWall"
    } else if hint.contains("sophos")
        || hint == "sfw"
        || (has("logcomponent") && has("logsubtype"))
        || (has("connevent") && has("connid"))
    {
        "Sophos"
    } else if hint.contains("juniper") {
        "Juniper"
    } else if hint.contains("cisco") {
        "Cisco"
    } else if hint.contains("pfsense") {
        "pfSense"
    } else {
        "Generic"
    }
}

fn local(stamp: &str) -> bool {
    re!(r"^[0-9]{4}[-/][0-9]{2}[-/][0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?$")
        .is_match(stamp)
}

fn sys_time(raw: &str) -> &str {
    re!(r"^(?:<[0-9]{1,3}>[0-9]? *)?([0-9]{4}[-/][0-9]{2}[-/][0-9]{2}[T ][0-9:.,]+(?:Z| ?[-+][0-9:]+| UTC)?|[A-Z][a-z]{2} +[0-9]{1,2} (?:[0-9]{4} )?[0-9:]+)")
        .captures(raw).and_then(|c|c.get(1)).map_or("",|x|x.as_str())
}

pub fn timestamp_with_zone(stamp: &str, zone: &str) -> String {
    if !zone.is_empty() && local(stamp) {
        let suffix = if matches!(zone, "UTC" | "Z") {
            "Z".to_owned()
        } else if let Some(c) = re!(r"^([+-][0-9]{2}):?([0-9]{2})$").captures(zone) {
            format!("{}:{}", &c[1], &c[2])
        } else {
            return stamp.into();
        };
        return format!(
            "{}T{}{}",
            stamp[..10].replace('/', "-"),
            &stamp[11..],
            suffix
        );
    }
    stamp.into()
}

fn utc(t: DateTime<Utc>) -> String {
    let mut stamp = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let nanos = t.timestamp_subsec_nanos();
    if nanos != 0 {
        stamp.push_str(format!(".{nanos:09}").trim_end_matches('0'));
    }
    stamp.push('Z');
    stamp
}

fn stamp(f: &Fields, raw: &str) -> String {
    let mut value = first(
        f,
        "timestamp time_generated generatedtime timegenerated devtime datetime starttime start rt eventcreated",
    );
    let joined;
    if value.is_empty() {
        let date = first(f, "date");
        let time = first(f, "time");
        joined = format!("{date} {time}");
        value = joined.trim();
        if date.is_empty() || time.is_empty() {
            let fallback = first(f, "eventtime ftntfgteventtime receivetime syslogtime");
            if !fallback.is_empty() {
                value = fallback
            }
        }
    }
    if value.is_empty() {
        value = sys_time(raw);
    }
    if let Ok(n) = value.parse::<i64>() {
        let t = match value.len() {
            10 => DateTime::from_timestamp(n, 0),
            13 => DateTime::from_timestamp_millis(n),
            16 => DateTime::from_timestamp_micros(n),
            19 => Some(DateTime::from_timestamp_nanos(n)),
            _ => None,
        };
        if let Some(t) = t {
            return utc(t);
        }
    }
    timestamp_with_zone(value, first(f, "tz timezone"))
}

fn pan_clock(value: &str) -> Option<DateTime<FixedOffset>> {
    let c=re!(r"^([0-9]{4}[-/][0-9]{2}[-/][0-9]{2})[T ]([0-9]{2}:[0-9]{2}:[0-9]{2})(?:[.,:]([0-9]{1,9}))? ?(Z|UTC|[+-](?:[01]?[0-9]|2[0-3]):?[0-5][0-9])$").captures(value.trim())?;
    let mut zone = c[4].replace(':', "");
    if zone == "UTC" {
        zone = "Z".into();
    }
    if zone != "Z" {
        if zone.len() == 4 {
            zone.insert(1, '0');
        }
        zone.insert(3, ':');
    }
    let fraction = c
        .get(3)
        .map_or_else(String::new, |v| format!(".{}", v.as_str()));
    DateTime::parse_from_rfc3339(&format!(
        "{}T{}{fraction}{zone}",
        c[1].replace('/', "-"),
        &c[2]
    ))
    .ok()
}

fn folded(f: &Fields, clocks_only: bool) -> Fields {
    let mut index = Fields::with_capacity(f.len());
    for (key, value) in f {
        let k = fold(key);
        if clocks_only
            && (matches!(value.as_str(), "" | "-")
                || !matches!(
                    k.as_str(),
                    "type"
                        | "timegeneratedhighres"
                        | "panostimegeneratedhighresolution"
                        | "timegeneratedhighresolution"
                        | "timestamphighres"
                        | "highrestimestamp"
                        | "highresolutiontimestamp"
                        | "receivetime"
                        | "syslogheader"
                        | "field103"
                        | "field108"
                        | "field26"
                        | "field28"
                        | "field34"
                        | "field31"
                        | "field37"
                        | "field73"
                ))
        {
            continue;
        }
        if index.get(&k).is_none_or(|old| value < old) {
            index.insert(k, value.clone());
        }
    }
    index
}

pub fn pan_time(stamp: &str, fields: &Fields) -> String {
    if let Some(t) = pan_clock(stamp) {
        return utc(t.to_utc());
    }
    if !stamp.is_empty() && !local(stamp) {
        return stamp.into();
    }
    let clocks = folded(fields, true);
    let get = |key: &str| first(&clocks, key);
    for key in [
        "timegeneratedhighres",
        "panostimegeneratedhighresolution",
        "timegeneratedhighresolution",
        "timestamphighres",
    ] {
        if let Some(t) = pan_clock(get(key)) {
            return utc(t.to_utc());
        }
    }
    let legacy = match get("type").to_ascii_uppercase().as_str() {
        "TRAFFIC" => "field103",
        "THREAT" | "URL" | "URLFILTERING" => "field108",
        "SYSTEM" => "field26",
        "CONFIG" => "field28",
        "AUTH" | "AUTHENTICATION" | "USERID" => "field34",
        "HIPMATCH" => "field31",
        "GLOBALPROTECT" => "field37",
        "DECRYPTION" => "field73",
        _ => "",
    };
    for value in [
        get("highrestimestamp"),
        get("highresolutiontimestamp"),
        get(legacy),
        get("receivetime"),
        sys_time(get("syslogheader")),
    ] {
        let Some(t) = pan_clock(value) else { continue };
        if t.to_utc() == DateTime::UNIX_EPOCH {
            continue;
        }
        // Receipt can supply the offset, but never replace a known generation clock.
        if stamp.is_empty() {
            return utc(t.to_utc());
        }
        return pan_clock(&timestamp_with_zone(stamp, &t.offset().to_string()))
            .map_or_else(|| stamp.into(), |t| utc(t.to_utc()));
    }
    stamp.into()
}

fn endpoints(f: &Fields, vendor: &str, out: &mut Fields) {
    for (side, address_keys, port_keys) in [
        (
            "src",
            "srcip sourceip sourceaddress srcaddr srcaddress src source cefsrc",
            "srcport sourceport spt sport sourceportnumber",
        ),
        (
            "dst",
            "dstip destinationip destinationaddress dstaddr dstaddress dst destination cefdst",
            "dstport destinationport dpt dport destinationportnumber",
        ),
    ] {
        let mut addr = first(f, address_keys);
        let mut port = first(f, port_keys);
        if vendor == "SonicWall" {
            if let Some((host, rest)) = addr
                .split_once(':')
                .filter(|(h, _)| h.contains('.') && !h.contains('['))
            {
                let mut parts = rest.splitn(3, ':');
                addr = host;
                port = parts.next().unwrap_or_default();
                set(
                    out,
                    &format!("{side}_interface"),
                    parts.next().unwrap_or_default(),
                );
                set(
                    out,
                    &format!("{side}_hostname"),
                    parts.next().unwrap_or_default(),
                );
            } else if let Some((host, rest)) =
                addr.strip_prefix('[').and_then(|s| s.split_once("]:"))
            {
                addr = host;
                let (p, interface) = rest.split_once(':').unwrap_or((rest, ""));
                port = p;
                set(out, &format!("{side}_interface"), interface);
            } else if let Some((hostport, interface)) = addr.rsplit_once(':')
                && interface.starts_with('X')
                && let Some((host, p)) = hostport.rsplit_once(':')
                && host.parse::<IpAddr>().is_ok()
            {
                addr = host;
                port = p;
                set(out, &format!("{side}_interface"), interface);
            }
        }
        if addr.parse::<IpAddr>().is_ok() {
            set(out, &format!("{side}_ip"), addr);
        }
        if side == "dst" && port.is_empty() && vendor == "Check Point" {
            port = first(f, "service");
        }
        if digits(port) && port.parse::<u16>().is_ok() {
            set(out, &format!("{side}_port"), port)
        }
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

pub(super) fn normalize(e: &mut Event) {
    let raw = &e.fields;
    let index;
    let f = if (e.vendor == "Fortinet" && !first(raw, "logid").is_empty())
        || (e.vendor == "Palo Alto" && !first(raw, "time_generated").is_empty())
    {
        raw
    } else {
        index = folded(raw, false);
        &index
    };
    if e.vendor.is_empty() {
        e.vendor = brand(f).into()
    }
    let mut out = Fields::with_capacity(16);
    endpoints(f, &e.vendor, &mut out);
    for (target, keys) in [
        (
            "action",
            "action act fwaction eventaction logsubtype disposition verdict deviceaction status",
        ),
        (
            "rule",
            "rule rulename accessrulename policyname policyid ftntfgtpolicyid fwrulename fwruleid ruleid matchid acl policy auth_policy",
        ),
        (
            "query",
            "query qname dnsquestionname dnsquery dns_query dnsqueryname dnsrrname",
        ),
        (
            "method",
            "method httpmethod http_method httprequestmethod csmethod requestmethod",
        ),
        (
            "url",
            "url urlfull urloriginal requesturl curi csuri urlfilename url_filename",
        ),
        (
            "user_agent",
            "useragent useragentoriginal httpuseragent cuseragent csuseragent cs(useragent) requestclientapplication",
        ),
        ("bytes", "bytes totalbytes networkbytes size length"),
    ] {
        if !raw.contains_key(target) {
            set(&mut out, target, first(f, keys));
        }
    }
    if e.vendor == "Fortinet" {
        set(&mut out, "user_agent", first(f, "agent"));
    }
    if matches!(e.vendor.as_str(), "Netfilter" | "Proxmox") {
        set(&mut out, "bytes", first(raw, "LEN"));
    }
    for (target, keys) in [
        (
            "bytes_sent",
            "sentbyte sentbytes sent_bytes bytessent sent out bytesfromclient",
        ),
        (
            "bytes_received",
            "rcvdbyte rcvdbytes recvbytes recv_bytes bytesreceived receivedbytes rcvd in bytesfromserver",
        ),
    ] {
        let value = first(f, keys);
        if digits(value) && value.parse::<u64>().is_ok() {
            set(&mut out, target, value);
        }
    }
    let mut proto = first(f, "protocol proto ipprotocol networktransport protocolid")
        .split('/')
        .next()
        .unwrap_or_default();
    if proto.is_empty() && e.vendor == "WatchGuard" {
        proto = first(f, "service").split_once('/').map_or("", |(_, p)| p);
    }
    set(
        &mut out,
        "protocol",
        match proto {
            "1" => "icmp",
            "6" => "tcp",
            "17" => "udp",
            "58" => "icmpv6",
            _ => proto,
        },
    );
    let mut t = stamp(f, &e.raw);
    if e.vendor == "Palo Alto" {
        t = pan_time(&t, raw);
    }
    for (k, v) in out {
        e.fields.entry(k).or_insert(v);
    }
    let counter = |k: &str| e.fields.get(k).filter(|s| digits(s))?.parse::<u64>().ok();
    if !e.fields.contains_key("bytes")
        && let (Some(a), Some(b)) = (counter("bytes_sent"), counter("bytes_received"))
        && let Some(total) = a.checked_add(b)
    {
        e.fields.insert("bytes".into(), total.to_string());
    }
    if !t.is_empty() {
        if let Some(original) = e.fields.get("timestamp").filter(|old| *old != &t).cloned() {
            set(&mut e.fields, "timestamp_original", &original);
        }
        e.fields.insert("timestamp".into(), t);
    }
}
