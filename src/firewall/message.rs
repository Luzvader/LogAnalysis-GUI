use super::{Event, Fields, add, fields::set, table};
use anyhow::{Context, Result};
use chrono::{DateTime, SecondsFormat};
use regex::Captures;

fn capture<'a>(c: &Captures<'a>, i: usize) -> &'a str {
    c.get(i).map_or("", |v| v.as_str())
}

fn assign(f: &mut Fields, names: &str, m: &Captures) -> Result<()> {
    for (i, key) in names.split_whitespace().enumerate() {
        add(f, key, capture(m, i + 1))?;
    }
    Ok(())
}

pub fn asa_connection(raw: &str, fields: &mut Fields) {
    let Some(c) =
        re!(r"(?i)\b(Built|Teardown) (?:(inbound|outbound) )?(?:TCP|UDP) connection ([0-9]+) for ")
            .captures(raw)
    else {
        return;
    };
    set(fields, "sessionid", &c[3]);
    if c[1].eq_ignore_ascii_case("Teardown") {
        if let Some(m) =
            re!(r"(?i)\bduration +([0-9]+):([0-5]?[0-9]):([0-5]?[0-9]) +bytes +([0-9]+)\b")
                .captures(raw)
        {
            set(fields, "bytes", &m[4]);
            if let Ok(h) = m[1].parse::<u64>()
                && h < 1 << 48
            {
                let minutes = m[2].parse::<u64>().unwrap_or_default();
                let seconds = m[3].parse::<u64>().unwrap_or_default();
                set(
                    fields,
                    "duration",
                    &(3600 * h + minutes * 60 + seconds).to_string(),
                );
            }
        }
        return;
    }
    let Some((mut src, mut dst)) = raw.split_once(" to ") else {
        return;
    };
    if capture(&c, 2).eq_ignore_ascii_case("outbound") {
        std::mem::swap(&mut src, &mut dst);
    }
    for (side, part) in [("src", src), ("dst", dst)] {
        if let Some(m) = re!(r"(?i)\(([.0-9a-f:]+)/([0-9]+)\)").captures(part) {
            set(fields, &format!("nat_{side}_ip"), &m[1]);
            set(fields, &format!("nat_{side}_port"), &m[2]);
        }
    }
}

pub(super) fn parse(e: &mut Event) -> Result<()> {
    let mut raw = e.raw.as_str();
    let f = &mut e.fields;
    if let Some(pos) = raw.find("CEF:") {
        return extension(f, &raw[pos..], true);
    }
    if let Some(pos) = raw.find("LEEF:") {
        return extension(f, &raw[pos..], false);
    }
    if raw.contains("logid=") && ["devid=", "vd=", "srcip="].iter().any(|k| raw.contains(k)) {
        e.vendor = "Fortinet".into();
    } else if ["CheckPoint ", " CP-GW ", "[action:\"", "loguid:\""]
        .iter()
        .any(|k| raw.contains(k))
    {
        e.vendor = "Check Point".into();
        if let Some((_, data)) = raw.split_once('[') {
            raw = data;
        }
    } else if raw.contains("msg_id=") || raw.contains("proc_id=") {
        e.vendor = "WatchGuard".into();
        if let Some(c)=re!(r"(?i)\b(Allow|Deny|Drop|Reject) +([.0-9a-f:]+) +([.0-9a-f:]+) +(\S+) +(?:(\d+) +(\d+) +)?(\S+) +(\S+) +.*?\(([^()]*)\)").captures(raw) {
            assign(f,"action src_ip dst_ip service src_port dst_port src_interface dst_interface rule",&c)?;
            f.insert("protocol".into(),c[4].rsplit('/').next().unwrap_or_default().into());
        } else if let Some(c)=re!(r"(?i)\b(Allow|Deny|Drop|Reject) +(\S+) +(\S+(?: +-\S+)?) +(?:(\d+) +)?(tcp|udp|icmp6?|esp|gre|ah) +(?:\d+ +\d+ +)?([.0-9a-f:]+) +([.0-9a-f:]+)(?: +(\d+) +(\d+))?").captures(raw) {
            assign(f,"action src_interface dst_interface length protocol src_ip dst_ip src_port dst_port",&c)?;
            if let Some((_,rule))=raw.strip_suffix(')').and_then(|s|s.rsplit_once('(')) {set(f,"rule",rule)}
            if let Some(t)=re!(r"\(([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.Z+-]+)\)").captures(raw) {set(f,"syslog_time",&t[1]);}
        }
    } else if raw.contains("%ASA-") || raw.contains("%FTD-") {
        e.vendor = "Cisco".into();
        if let Some(c)=re!(r"(?i)%(?:ASA|FTD)-([0-9])-([0-9]+): (Deny|Built|Teardown) *(inbound |outbound )?(\w+).*?(?:src|for) +([^: ]+):([.0-9a-f:]+)/([0-9]+).*?(?:dst|to) +([^: ]+):([.0-9a-f:]+)/([0-9]+)").captures(raw) {
            let names=if capture(&c,4).eq_ignore_ascii_case("outbound ") {
                "severity message_id action direction protocol dst_interface dst_ip dst_port src_interface src_ip src_port"
            } else {
                "severity message_id action direction protocol src_interface src_ip src_port dst_interface dst_ip dst_port"
            };
            assign(f,names,&c)?;
            if let Some(r)=re!(r#"access-group +"([^"]+)""#).captures(raw) {set(f,"rule",&r[1]);}
            asa_connection(raw,f);
        } else if let Some(c)=re!(r"%(?:ASA|FTD)-(?:[a-zA-Z]+-)?([0-9])-([0-9]+):").captures(raw) {
            assign(f,"severity message_id",&c)?;
            if let Some(nat)=re!(r"(?i)(Built|Teardown) (?:dynamic|static) (\w+) translation from ([^: ]+):([.0-9a-f:]+)/([0-9]+) to ([^: ]+):([.0-9a-f:]+)/([0-9]+)").captures(raw) {
                assign(f,"action protocol real_interface real_ip real_port mapped_interface mapped_ip mapped_port",&nat)?;
            }
        }
    } else if raw.contains("RT_FLOW_SESSION_") || raw.contains("APPTRACK_SESSION_") {
        e.vendor = "Juniper".into();
        if let Some((_, action)) = raw.split_once("_SESSION_") {
            set(
                f,
                "action",
                action
                    .split(' ')
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches(':'),
            );
        }
        if let Some(c) = re!(r"([.0-9a-fA-F:]+)/([0-9]+)->([.0-9a-fA-F:]+)/([0-9]+)").captures(raw)
        {
            return assign(f, "src_ip src_port dst_ip dst_port", &c);
        }
    } else if raw.contains(" SRC=") && raw.contains(" DST=") && raw.contains(" PROTO=") {
        if let Some(c)=re!(r"^(\d+) (\d+) (\S+) (\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}) (?:(?:policy )?([\w-]+): )?(?:IN|OUT)=").captures(raw) {
            e.vendor="Proxmox".into();
            assign(f,"vmid log_level chain",&c)?;
            if let Ok(t)=DateTime::parse_from_str(&c[4],"%d/%b/%Y:%H:%M:%S %z") {set(f,"timestamp",&t.to_rfc3339_opts(SecondsFormat::Secs,true));}
            set(f,"action",capture(&c,5));
        } else if raw.contains(" kernel: ")&&(raw.contains(" IN=")||raw.contains(" OUT=")) {
            e.vendor="Netfilter".into();
        }
    } else if table::positional(raw, f, &mut e.vendor)? {
        return Ok(());
    }
    key_values(f, raw, e.vendor == "Check Point", false)
}

fn unescape(s: &str, cef: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(next) = chars.next()
        {
            match next {
                '\\' => out.push(next),
                '"' if !cef => out.push(next),
                '=' | '|' if cef => out.push(next),
                'n' if cef => out.push('\n'),
                'r' if cef => out.push('\r'),
                _ => {
                    out.push('\\');
                    out.push(next);
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn extension(f: &mut Fields, mut s: &str, cef: bool) -> Result<()> {
    let names = if cef {
        "format deviceVendor deviceProduct deviceVersion eventID name severity"
    } else if s.starts_with("LEEF:2.") {
        "format deviceVendor deviceProduct deviceVersion eventID delimiter"
    } else {
        "format deviceVendor deviceProduct deviceVersion eventID"
    };
    for key in names.split_whitespace() {
        let mut escape = false;
        let i = s
            .bytes()
            .position(|b| {
                if escape {
                    escape = false;
                    return false;
                }
                escape = b == b'\\';
                b == b'|'
            })
            .context("cabecera CEF/LEEF incompleta")?;
        f.insert(key.into(), unescape(&s[..i], true));
        s = &s[i + 1..];
    }
    if cef {
        return key_values(f, s, false, true);
    }
    let mut delim = f
        .get("delimiter")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "\t".into());
    if let Some(hex) = delim.strip_prefix("0x").or_else(|| delim.strip_prefix('x')) {
        delim = char::from_u32(u16::from_str_radix(hex, 16)? as u32)
            .context("delimitador LEEF inválido")?
            .to_string();
    }
    for attr in s.split(&delim) {
        if let Some((k, v)) = attr.split_once('=') {
            add(f, k.trim(), v)?;
        }
    }
    Ok(())
}

fn key_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'/')
}

fn key_values(f: &mut Fields, raw: &str, cp: bool, cef: bool) -> Result<()> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && key_byte(bytes[i]) {
            i += 1;
        }
        let colon = cp && bytes.get(i) == Some(&b':');
        if i == start || (!colon && bytes.get(i) != Some(&b'=')) {
            i += 1;
            continue;
        }
        let key = &raw[start..i];
        i += 1;
        if colon {
            while bytes.get(i) == Some(&b' ') {
                i += 1;
            }
        }
        if !cef && bytes.get(i) == Some(&b'"') {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                i += 1;
            }
            let value = &raw[start..i];
            if value.contains('\\') {
                add(f, key, &unescape(value, false))?;
            } else {
                add(f, key, value)?;
            }
            i += 1;
        } else {
            let start = i;
            while i < bytes.len() {
                let c = bytes[i];
                if matches!(c, b'\t' | b'\r' | b'\n') || (colon && c == b';') {
                    break;
                }
                if c == b' ' || (!cef && matches!(c, b',' | b';' | b'|')) {
                    if !cef && !colon {
                        break;
                    }
                    let mut j = i + 1;
                    while j < bytes.len() && key_byte(bytes[j]) {
                        j += 1;
                    }
                    if j > i + 1 && bytes.get(j) == Some(&b'=') {
                        break;
                    }
                }
                i += 1;
            }
            let value = &raw[start..i];
            if cef {
                add(f, key, &unescape(value.trim_end_matches(' '), true))?;
            } else {
                add(f, key, value)?;
            }
        }
    }
    Ok(())
}
