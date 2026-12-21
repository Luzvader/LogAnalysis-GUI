use super::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv6Addr};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct TrafficQuery {
    a: Value,
    b: Value,
    mode: String,
    metric: String,
    sensor: Vec<Option<String>>,
    skip: Vec<i64>,
}

#[derive(Default, Copy, Clone)]
struct Counter {
    measured: i64,
    bytes: u128,
}
impl Counter {
    fn add(&mut self, n: u64) {
        self.measured += 1;
        self.bytes += u128::from(n);
    }
}

type Pair = [u8; 32];
type Groups = [Counter; 2];

fn ip(s: &str) -> Option<[u8; 16]> {
    Some(match s.parse().ok()? {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    })
}

fn pair(fields: &Value) -> Option<Pair> {
    let mut key = [0; 32];
    key[..16].copy_from_slice(&ip(text(fields, "src_ip"))?);
    key[16..].copy_from_slice(&ip(text(fields, "dst_ip"))?);
    Some(key)
}

#[derive(Default)]
struct Ranking {
    best: Vec<(Pair, Groups)>,
    total: i64,
}

impl Ranking {
    fn add(&mut self, key: Pair, counts: Groups) {
        let rank = |ab: Groups| ab[0].bytes.max(ab[1].bytes);
        self.total += 1;
        let pos = self.best.partition_point(|(other, ab)| {
            rank(*ab) > rank(counts) || rank(*ab) == rank(counts) && *other < key
        });
        if pos < 50 {
            self.best.insert(pos, (key, counts));
            self.best.truncate(50);
        }
    }

    fn result(self) -> Result<Vec<Value>> {
        let addr = |bytes: &[u8]| -> Result<String> {
            let octets: [u8; 16] = bytes.try_into()?;
            Ok(IpAddr::V6(Ipv6Addr::from(octets))
                .to_canonical()
                .to_string())
        };
        self.best
            .into_iter()
            .map(|(key, [a, b])| {
                Ok(json!({
                    "Source":addr(&key[..16])?, "Destination":addr(&key[16..])?,
                    "AEvents":a.measured, "BEvents":b.measured,
                    "ABytes":a.bytes.to_string(),"BBytes":b.bytes.to_string(),
                }))
            })
            .collect()
    }
}

#[derive(Default)]
struct Accumulator {
    events: [i64; 2],
    groups: Groups,
    pairs: HashMap<Pair, Groups>,
    spills: Option<Connection>,
}

impl Accumulator {
    fn add(&mut self, index: usize, key: Pair, value: &str) -> Result<()> {
        if value.starts_with('+') {
            return Ok(());
        }
        if let Ok(n) = value.parse::<u64>() {
            self.groups[index].add(n);
            self.pairs.entry(key).or_default()[index].add(n);
            if self.pairs.len() >= 250_000 {
                self.flush()?;
            }
        }
        Ok(())
    }

    // An empty SQLite filename creates a private on-disk database removed on close.
    // Keep counters as blobs to avoid coercion to floating point above i64::MAX.
    fn flush(&mut self) -> Result<()> {
        if self.pairs.is_empty() {
            return Ok(());
        }
        if self.spills.is_none() {
            let db = Connection::open("")?;
            db.execute_batch("PRAGMA temp_store=FILE; CREATE TABLE partial(pair BLOB,a INTEGER,b INTEGER,abytes BLOB,bbytes BLOB);")?;
            self.spills = Some(db);
        }
        let tx = self
            .spills
            .as_mut()
            .context("almacén temporal no disponible")?
            .transaction()?;
        {
            let mut stmt = tx.prepare_cached("INSERT INTO partial VALUES(?,?,?,?,?)")?;
            for (key, [a, b]) in self.pairs.drain() {
                stmt.execute(params![
                    key,
                    a.measured,
                    b.measured,
                    a.bytes.to_be_bytes(),
                    b.bytes.to_be_bytes()
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn ranking(&mut self) -> Result<Ranking> {
        let mut rank = Ranking::default();
        if self.spills.is_none() {
            for (key, counts) in self.pairs.drain() {
                rank.add(key, counts);
            }
            return Ok(rank);
        }
        self.flush()?;
        let mut stmt = self
            .spills
            .as_ref()
            .context("almacén temporal no disponible")?
            .prepare("SELECT * FROM partial ORDER BY pair")?;
        let mut rows = stmt.query([])?;
        let mut last = None;
        let mut groups = Groups::default();
        while let Some(row) = rows.next()? {
            let key: Pair = row.get(0)?;
            if let Some(prev) = last
                && key != prev
            {
                rank.add(prev, groups);
                groups = Groups::default();
            }
            last = Some(key);
            for (i, c) in groups.iter_mut().enumerate() {
                c.measured += row.get::<_, i64>(1 + i)?;
                c.bytes += u128::from_be_bytes(row.get(3 + i)?);
            }
        }
        if let Some(key) = last {
            rank.add(key, groups);
        }
        Ok(rank)
    }

    fn finish(mut self, compare: bool) -> Result<Value> {
        let rank = self.ranking()?;
        let group = |index: usize| {
            let c = self.groups[index];
            json!({"Events":self.events[index],"Measured":c.measured,"Bytes":c.bytes.to_string()})
        };
        let mut result = json!({"A":group(0),"TotalPairs":rank.total,"Pairs":rank.result()?,"Audit":[null,null]});
        if compare {
            result["B"] = group(1);
        }
        Ok(result)
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Audit {
    sensor: String,
    sensors: HashMap<String, i64>,
    not_closures: i64,
    other_sensors: i64,
    unique: i64,
    duplicates: i64,
    skip: i64,
    excluded: Vec<Value>,
}
fn reference(row: &Value) -> Value {
    json!({"Source":row["Source"],"Member":row["Member"],"ID":row["ID"],"Line":row["Line"]})
}
impl Audit {
    fn include(&mut self, row: &Value, seen: &Connection) -> Result<bool> {
        let fields = &row["Fields"];
        if phase(fields) != "end" {
            self.not_closures += 1;
            return Ok(false);
        }
        let device = first(
            fields,
            &[
                "devid",
                "serial",
                "Serial Number",
                "serial_number",
                "device_id",
                "device_name",
                "devname",
                "device_name_id",
            ],
        );
        let mut sensor = format!("{} · ", text(fields, "vendor"));
        if device.is_empty() {
            sensor.push_str(text(row, "Source"));
            if !text(row, "Member").is_empty() {
                sensor.push_str(" / ");
                sensor.push_str(text(row, "Member"));
            }
        } else {
            sensor.push_str(device);
        }
        ensure!(
            sensor.len() <= 1024
                && (self.sensors.len() < 4096 || self.sensors.contains_key(&sensor)),
            "demasiados sensores o identificador demasiado largo, acota la fuente"
        );
        *self.sensors.entry(sensor.clone()).or_default() += 1;
        if self.sensor.is_empty() {
            self.sensor = sensor.clone();
        }
        if self.sensor != sensor {
            self.other_sensors += 1;
            return Ok(false);
        }
        let raw = text(row, "Raw");
        ensure!(
            !raw.is_empty(),
            "cierre sin registro original, no se puede comprobar la duplicación"
        );
        let hash: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        let added = seen
            .prepare_cached("INSERT OR IGNORE INTO seen VALUES(?,?,?,?,?)")?
            .execute(params![
                hash,
                text(row, "Source"),
                text(row, "Member"),
                row["ID"].as_i64(),
                row["Line"].as_i64()
            ])?;
        if added == 1 {
            self.unique += 1;
            return Ok(true);
        }
        self.duplicates += 1;
        if self.duplicates > self.skip && self.excluded.len() < 50 {
            let original=seen.prepare_cached("SELECT source,member,id,line FROM seen WHERE hash=?")?
                .query_row([hash],|r|Ok(json!({"Source":r.get::<_,String>(0)?,"Member":r.get::<_,String>(1)?,"ID":r.get::<_,i64>(2)?,"Line":r.get::<_,i64>(3)?})))?;
            self.excluded
                .push(json!({"Original":original,"Duplicate":reference(row)}));
        }
        Ok(false)
    }
}

const TRAFFIC_KEYS: &[&str] = &["src_ip", "dst_ip", "bytes", "bytes_sent", "bytes_received"];
pub fn traffic(db: &Connection, input: &Value) -> Result<Value> {
    let q: TrafficQuery = decode(input)?;
    let metric = match q.metric.as_str() {
        "" | "total" => "bytes",
        "sent" => "bytes_sent",
        "received" => "bytes_received",
        _ => anyhow::bail!("métrica, modo o página de tráfico no válidos"),
    };
    ensure!(
        matches!(q.mode.as_str(), "" | "rows" | "closures")
            && q.skip.iter().all(|n| *n >= 0)
            && q.skip.len() <= 2
            && q.sensor.len() <= 2,
        "métrica, modo o página de tráfico no válidos"
    );
    let mut acc = Accumulator::default();
    let mut audits: [Option<Audit>; 2] = [None, None];
    snapshot(db, |db| {
        for (i, filter) in [&q.a, &q.b].into_iter().enumerate() {
            if i == 1 && q.b.is_null() {
                break;
            }
            let f = Filter::new(db, filter)?;
            let mut keys = f.keys();
            keys.extend(TRAFFIC_KEYS.iter().map(|k| format!("f{k}")));
            let seen = if q.mode == "closures" {
                keys.extend(["line", "raw"].map(String::from));
                keys.extend(
                    filter::SESSION_KEYS
                        .iter()
                        .chain(&[
                            "devid",
                            "serial",
                            "Serial Number",
                            "serial_number",
                            "device_id",
                            "device_name",
                            "devname",
                            "device_name_id",
                        ])
                        .map(|k| format!("f{k}")),
                );
                audits[i] = Some(Audit {
                    sensor: q.sensor.get(i).cloned().flatten().unwrap_or_default(),
                    skip: q.skip.get(i).copied().unwrap_or_default(),
                    ..Audit::default()
                });
                let seen = Connection::open("")?;
                seen.execute_batch("CREATE TABLE seen(hash BLOB PRIMARY KEY,source TEXT,member TEXT,id INTEGER,line INTEGER) WITHOUT ROWID; BEGIN")?;
                Some(seen)
            } else {
                None
            };
            walk(db, &f, 0, Some(&keys), |_, selected| {
                for (row, _) in selected.into_iter().flatten() {
                    acc.events[i] += 1;
                    if let (Some(audit), Some(seen)) = (&mut audits[i], &seen)
                        && !audit.include(&row, seen)?
                    {
                        continue;
                    }
                    if let Some(key) = pair(&row["Fields"]) {
                        acc.add(i, key, text(&row["Fields"], metric))?;
                    }
                }
                Ok(true)
            })?;
        }
        Ok(())
    })?;
    let mut result = acc.finish(!q.b.is_null())?;
    result["Audit"] = serde_json::to_value(audits)?;
    Ok(result)
}

pub fn summary_traffic(db: &Connection, q: &Value) -> Result<(Value, Value)> {
    let mut metrics: [Accumulator; 3] = Default::default();
    let summary = stats::summarize(db, q, TRAFFIC_KEYS, |row| {
        let fields = &row["Fields"];
        let key = pair(fields);
        for (acc, metric) in metrics
            .iter_mut()
            .zip(["bytes", "bytes_sent", "bytes_received"])
        {
            acc.events[0] += 1;
            if let Some(key) = key {
                acc.add(0, key, text(fields, metric))?;
            }
        }
        Ok(())
    })?;
    let [total, sent, received] = metrics;
    let mut result = total.finish(false)?;
    for (name, acc) in [("Sent", sent), ("Received", received)] {
        let r = acc.finish(false)?;
        result[name] =
            json!({"Measured":r["A"]["Measured"],"Bytes":r["A"]["Bytes"],"Pairs":r["Pairs"]});
    }
    Ok((summary, result))
}

#[cfg(test)]
#[test]
fn ranking_merges_spilled_groups_before_selecting_the_top_fifty() -> Result<()> {
    let mut acc = Accumulator::default();
    for i in 0..60u8 {
        acc.add(0, [i; 32], "1")?;
    }
    acc.flush()?;
    acc.add(0, [59; 32], "18446744073709551615")?;
    acc.add(1, [58; 32], "15")?;
    let result = acc.finish(true)?;
    assert_eq!(result["TotalPairs"], 60);
    assert_eq!(result["Pairs"].as_array().unwrap().len(), 50);
    assert_eq!(result["Pairs"][0]["ABytes"], "18446744073709551616");
    assert_eq!(result["Pairs"][1]["BBytes"], "15");
    Ok(())
}
