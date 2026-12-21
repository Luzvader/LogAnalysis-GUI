use super::{Event, Fields, MAX_FIELDS, add, fold, pan};
use anyhow::{Result, bail, ensure};

#[derive(Default)]
pub(super) struct Table {
    pub sep: u8,
    names: Vec<String>,
}

fn split(raw: &str, sep: u8, lazy: bool) -> Result<Vec<String>> {
    if sep == b' ' {
        return Ok(raw.split_whitespace().map(str::to_owned).collect());
    }
    ensure!(
        raw.bytes().filter(|b| *b == sep).count() <= MAX_FIELDS * 2,
        "registro CSV con demasiados separadores"
    );
    if !raw.contains('"') {
        return Ok(raw.split(sep as char).map(str::to_owned).collect());
    }
    if !lazy {
        let mut start = true;
        let mut inside = false;
        let mut end = false;
        let mut bytes = raw.bytes().peekable();
        while let Some(c) = bytes.next() {
            if inside {
                if c == b'"' && bytes.next_if_eq(&b'"').is_none() {
                    inside = false;
                    end = true;
                }
            } else if c == sep {
                start = true;
                end = false;
            } else if c == b'"' && start {
                start = false;
                inside = true;
            } else if c == b'"' || end {
                bail!("comillas CSV fuera de posición")
            } else {
                start = false;
            }
        }
        ensure!(!inside, "comillas CSV sin cerrar");
    }
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(sep)
        .has_headers(false)
        .from_reader(raw.as_bytes());
    let record = reader.records().next().transpose()?.unwrap_or_default();
    Ok(record.iter().map(|s| s.replace("\r\n", "\n")).collect())
}

impl Table {
    pub fn fields(names: &str) -> Self {
        Self {
            sep: b' ',
            names: names.split_whitespace().map(str::to_owned).collect(),
        }
    }

    pub fn header(raw: &str) -> Self {
        if raw.trim_start().starts_with('{') || raw.starts_with('<') {
            return Self::default();
        }
        for sep in *b"\t;,|" {
            if !raw.as_bytes().contains(&sep) {
                continue;
            }
            let Ok(mut names) = split(raw, sep, false) else {
                continue;
            };
            if names.len() < 2 {
                continue;
            }
            let mut labels = 0;
            let mut known = 0;
            for key in &mut names {
                *key = key.trim().to_owned();
                if matches!(
                    fold(key).as_str(),
                    "timestamp"
                        | "time"
                        | "date"
                        | "datetime"
                        | "receivetime"
                        | "generatedtime"
                        | "src"
                        | "source"
                        | "srcip"
                        | "sourceip"
                        | "sourceaddress"
                        | "dst"
                        | "destination"
                        | "dstip"
                        | "destinationip"
                        | "destinationaddress"
                        | "action"
                        | "protocol"
                        | "eventtime"
                        | "srcport"
                        | "dstport"
                        | "logid"
                        | "transip"
                        | "spt"
                        | "dpt"
                        | "origin"
                        | "blade"
                        | "message"
                        | "serialnumber"
                        | "rulename"
                        | "devname"
                        | "devicename"
                        | "vendor"
                ) {
                    known += 1;
                }
                if key.len() < 160
                    && !key.contains(['=', ':'])
                    && key.chars().any(char::is_alphabetic)
                {
                    labels += 1;
                }
            }
            if known >= 2
                || (labels == names.len()
                    && !raw.contains('=')
                    && !raw.contains("CEF:")
                    && !raw.contains("LEEF:"))
            {
                return Self { sep, names };
            }
        }
        Self::default()
    }

    pub fn count(&self) -> usize {
        self.names.len()
    }

    pub fn parse(&self, e: &mut Event) -> Result<()> {
        if self.sep == b' ' {
            e.vendor = "Windows Firewall".into();
        }
        columns(&mut e.fields, &self.names, split(&e.raw, self.sep, false)?)
    }
}

fn columns(fields: &mut Fields, names: &[String], values: Vec<String>) -> Result<()> {
    for (i, v) in values.into_iter().enumerate() {
        let key = names.get(i).map_or("", String::as_str);
        if matches!(key, "" | "_") {
            add(fields, &format!("field_{}", i + 1), &v)?;
        } else {
            add(fields, key, &v)?;
        }
    }
    Ok(())
}

pub(super) fn positional(raw: &str, fields: &mut Fields, vendor: &mut String) -> Result<bool> {
    let sep = if raw.contains(',') {
        b','
    } else if raw.contains('=') {
        return Ok(false);
    } else if let Some(s) = b"\t;|".iter().copied().find(|c| raw.as_bytes().contains(c)) {
        s
    } else {
        return Ok(false);
    };
    let data = raw.split_once("filterlog:").map_or(raw, |(_, s)| s.trim());
    let mut values = match split(data, sep, false) {
        Ok(v) => v,
        Err(_) if data.contains(",THREAT,") => {
            fields.insert("parse_warning".into(), "nonstandard_csv_quotes".into());
            split(data, sep, true)?
        }
        Err(_) => return Ok(false),
    };
    let pan = (sep == b',' && values.len() >= 7)
        .then(|| pan::columns(&values[3]))
        .flatten();
    let pf = sep == b','
        && values.len() >= 17
        && matches!(values[6].as_str(), "pass" | "block" | "match")
        && matches!(values[8].as_str(), "4" | "6");
    if (pan.is_some() || pf && values[0].contains(" filterlog "))
        && let Some((header, value)) = values[0].rsplit_once(' ')
    {
        fields.insert("syslog_header".into(), header.into());
        values[0] = value.into();
    }
    if let Some(names) = pan {
        *vendor = "Palo Alto".into();
        columns(fields, names, values)?;
    } else if pf {
        *vendor = "pfSense".into();
        let mut names = String::from(
            "rule subrule anchor tracker interface reason action direction ip_version ",
        );
        let proto = if values[8] == "4" {
            names.push_str("tos ecn ttl id offset flags protocol_id protocol ");
            &values[16]
        } else {
            names.push_str("traffic_class flow_label hop_limit protocol protocol_id ");
            &values[12]
        };
        names.push_str("length src dst ");
        if proto.eq_ignore_ascii_case("tcp") || proto.eq_ignore_ascii_case("udp") {
            names.push_str(
                "src_port dst_port data_length tcp_flags sequence ack window urg options",
            );
        }
        columns(fields, &Table::fields(&names).names, values)?;
    } else {
        if values.len() < 3 || raw.contains('=') {
            return Ok(false);
        }
        columns(fields, &[], values)?;
    }
    Ok(true)
}
