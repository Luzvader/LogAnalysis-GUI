use super::*;
use chrono::{DateTime, NaiveDateTime};
use firewall::Event;
use std::collections::HashSet;

const UNDATED: (i64, i64) = (1 << 62, 0);
const SENT: &[&str] = &[
    "sentbyte",
    "sent_bytes",
    "sentbytes",
    "Bytes Sent",
    "bytessent",
    "sent",
    "out",
    "bytesfromclient",
];
const RECEIVED: &[&str] = &[
    "rcvdbyte",
    "rcvd_bytes",
    "rcvdbytes",
    "recv_bytes",
    "recvbytes",
    "Bytes Received",
    "bytesreceived",
    "receivedbytes",
    "rcvd",
    "in",
    "bytesfromserver",
];
pub fn event_time(stamp: &str) -> Option<(i64, i64)> {
    if stamp.is_empty() {
        return None;
    }
    if stamp.len() >= 10
        && let Ok(v) = stamp.parse::<i64>()
        && v > 0
    {
        let mut d = 1;
        while v / d >= 100_000_000_000 {
            d *= 1000;
        }
        return Some((v / d, (v % d) * (1_000_000_000 / d)));
    }
    // Older cases use both fractional separators. Only normalize the parser input.
    let normalized;
    let stamp = if stamp.contains(',') {
        normalized = stamp.replacen(',', ".", 1);
        normalized.as_str()
    } else {
        stamp
    };
    let time = DateTime::parse_from_rfc3339(stamp)
        .ok()
        .map(|t| t.to_utc())
        .or_else(|| {
            [
                "%Y-%m-%d %H:%M:%S%.f%:z",
                "%Y-%m-%dT%H:%M:%S%.f%z",
                "%Y/%m/%d %H:%M:%S%.f%:z",
            ]
            .iter()
            .find_map(|fmt| {
                DateTime::parse_from_str(stamp, fmt)
                    .ok()
                    .map(|t| t.to_utc())
            })
        })
        .or_else(|| {
            let stamp = stamp
                .strip_suffix(" UTC")
                .or_else(|| stamp.strip_suffix('Z'))
                .unwrap_or(stamp);
            [
                "%Y-%m-%d %H:%M:%S%.f",
                "%Y/%m/%d %H:%M:%S%.f",
                "%Y-%m-%dT%H:%M:%S%.f",
                "%b %e %Y %H:%M:%S%.f",
                "%b %e %Y %H:%M:%S%.f:",
            ]
            .iter()
            .find_map(|fmt| {
                NaiveDateTime::parse_from_str(stamp, fmt)
                    .ok()
                    .map(|t| t.and_utc())
            })
        })?;
    Some((time.timestamp(), time.timestamp_subsec_nanos().into()))
}

#[test]
fn legacy_decimal_comma_timestamps() {
    let sec = 1_772_716_512;
    assert_eq!(
        event_time("2026-03-05T13:15:12,113Z"),
        Some((sec, 113_000_000))
    );
    for stamp in [
        "2026-03-05T13:15:12.123456789Z",
        "2026-03-05T14:45:12,123456789+01:30",
        "2026-03-05 08:15:12,123456789 -0500",
        "2026/03/05 13:15:12,123456789",
    ] {
        assert_eq!(event_time(stamp), Some((sec, 123_456_789)), "{stamp}");
    }
    assert_eq!(event_time("2026-03-05T13:15:12,1,2Z"), None);
}

#[derive(Default)]
struct Column {
    data: Vec<u8>,
    n: usize,
}
impl Column {
    fn append(&mut self, row: usize, value: &str) {
        self.data.resize(self.data.len() + row - self.n, 0);
        codec::put_size(value.len() + 1, &mut self.data);
        self.data.extend(value.as_bytes());
        self.n = row + 1;
    }
}
#[derive(Default)]
struct Block {
    columns: HashMap<String, Column>,
    times: Vec<(i64, i64)>,
    size: usize,
    member: String,
}
fn bounds(times: &[(i64, i64)]) -> (i64, i64) {
    let mut dated = times.iter().filter(|t| **t != UNDATED).map(|t| t.0);
    let first = dated.next().unwrap_or_default();
    dated.fold((first, first), |(lo, hi), t| (lo.min(t), hi.max(t)))
}
fn timeline(db: &Connection, id: i64, first: i64, times: &[(i64, i64)]) -> Result<()> {
    db.execute("INSERT INTO timeline(id,block,sec,nano) SELECT ?1+key,?2,value->>0,value->>1 FROM json_each(?3)",params![first,id,serde_json::to_string(times)?])?;
    Ok(())
}
impl Block {
    fn push(&mut self, mut e: Event, keys: &mut BTreeSet<String>) -> Result<()> {
        ensure!(!e.raw.contains('\0'), "datos binarios no reconocidos");
        let row = self.times.len();
        let mut put = |k: String, v: &str| {
            self.size += v.len() + 1;
            self.columns.entry(k).or_default().append(row, v);
        };
        put("raw".into(), &e.raw);
        put("line".into(), &e.line.to_string());
        put("fvendor".into(), &e.vendor);
        let stamp = e.fields.get("timestamp").and_then(|v| event_time(v));
        self.times.push(stamp.unwrap_or(UNDATED));
        if let Some((sec, _)) = stamp {
            put("ts".into(), &sec.to_string());
        }
        if let Some(old) = e.fields.remove("vendor")
            && old != e.vendor
        {
            let mut k = String::from("original.vendor");
            while e.fields.contains_key(&k) {
                k = format!("original.{k}");
            }
            e.fields.insert(k, old);
        }
        for (k, v) in e.fields {
            ensure!(
                !k.is_empty() && k.len() <= 512 && !k.contains('\0'),
                "nombre de campo no admitido"
            );
            put(format!("f{k}"), &v);
            keys.insert(k);
            ensure!(keys.len() <= 4096, "demasiados campos por caso");
        }
        Ok(())
    }
    fn flush(
        &mut self,
        db: &Connection,
        src: &str,
        first: i64,
        count: &mut i64,
        report: &mut dyn FnMut(i64) -> Result<()>,
    ) -> Result<()> {
        let n = self.times.len();
        if n == 0 {
            return Ok(());
        }
        let start = first + *count;
        let (lo, hi) = bounds(&self.times);
        db.execute(
            "INSERT INTO blocks(source,member,first,n,lo,hi) VALUES(?,?,?,?,?,?)",
            params![src, self.member, start, n as i64, lo, hi],
        )?;
        let id = db.last_insert_rowid();
        timeline(db, id, start, &self.times)?;
        let mut st = db.prepare_cached("INSERT INTO cols VALUES(?,?,?)")?;
        let mut enc = snap::raw::Encoder::new();
        for (k, c) in self.columns.drain() {
            st.execute(params![id, k, enc.compress_vec(&c.data)?])?;
        }
        *count += n as i64;
        report(*count)?;
        self.times.clear();
        self.size = 0;
        Ok(())
    }
}
pub(super) fn copy_hash(r: &mut dyn Read, w: &mut dyn Write, limit: u64) -> Result<(u64, String)> {
    let mut hash = Sha256::new();
    let mut buf = vec![0; 256 << 10];
    let mut size = 0;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        ensure!(size <= limit, "fuente demasiado grande");
        hash.update(&buf[..n]);
        w.write_all(&buf[..n])?;
    }
    Ok((size, format!("{:x}", hash.finalize())))
}
pub fn add(
    dir: &Path,
    db: &mut Connection,
    name: &str,
    r: &mut dyn Read,
    want: Option<(&str, u64)>,
    report: &mut dyn FnMut(i64) -> Result<()>,
) -> Result<Value> {
    let name = name.rsplit(['\\', '/']).next().unwrap_or_default();
    ensure!(
        !matches!(name, "" | "." | "..") && name.len() <= 512 && !name.contains('\0'),
        "nombre de fuente inválido"
    );
    let id = new_id();
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    let (size, digest) = copy_hash(r, &mut file, want.map_or(MAX_BYTES, |w| w.1.min(MAX_BYTES)))?;
    file.as_file().sync_all()?;
    if let Some((hash, len)) = want {
        ensure!(
            size == len && hash == digest,
            "SHA-256 de la evidencia incorrecto"
        );
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (first, used, total): (i64, i64, i64) = tx.query_row(
        "SELECT COALESCE(SUM(n),0)+1,COALESCE(SUM(size),0),COUNT(*) FROM sources",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    ensure!(
        used >= 0 && used as u64 + size <= MAX_BYTES && total < 10000,
        "máximo 256 GiB de originales y 10 000 fuentes por caso"
    );
    let mut keys = fields(&tx)?;
    keys.insert("vendor".into());
    let mut count = 0;
    let mut block = Block::default();
    let mut multiple = false;
    firewall::read(file.path(), name, &mut |member, event| {
        if member != block.member {
            multiple |= !block.member.is_empty();
            block.flush(&tx, &id, first, &mut count, report)?;
            block.member = member.to_owned();
        }
        block.push(event, &mut keys)?;
        if block.times.len() >= 4096
            || block.size >= 4 << 20
            || block.times.len() * block.columns.len() >= 512 * 1024
        {
            block.flush(&tx, &id, first, &mut count, report)?;
        }
        Ok(())
    })?;
    block.flush(&tx, &id, first, &mut count, report)?;
    ensure!(count > 0, "sin registros reconocibles");
    for key in keys {
        tx.execute("INSERT OR IGNORE INTO fields VALUES(?)", [key])?;
    }
    tx.execute(
        "INSERT INTO sources VALUES(?,?,?,?,?)",
        params![id, name, digest, size as i64, count],
    )?;
    if multiple && total == 0 && want.is_none() {
        tx.execute("UPDATE info SET view=CAST(json_set(CAST(view AS TEXT),'$.DefaultOrder','chronological') AS BLOB)",[])?;
    }
    let path = dir.join(format!("{id}.bin"));
    drop(file.persist_noclobber(&path)?);
    if let Err(e) = tx.commit() {
        fs::remove_file(path)?;
        return Err(e.into());
    }
    Ok(json!({"ID":id,"Name":name,"SHA256":digest,"Size":size,"Count":count}))
}

fn values(data: &[u8], n: usize, mut put: impl FnMut(usize, &str) -> Result<()>) -> Result<()> {
    let decoded = codec::decode(data)?;
    let mut bytes = decoded.as_slice();
    let mut i = 0;
    while !bytes.is_empty() {
        let len = codec::size(&mut bytes)?;
        ensure!(i < n && len <= bytes.len() + 1, "índice dañado");
        if len > 0 {
            let (value, rest) = bytes.split_at(len - 1);
            put(i, std::str::from_utf8(value)?)?;
            bytes = rest;
        }
        i += 1;
    }
    Ok(())
}
pub(super) fn cell(db: &Connection, block: i64, key: &str, i: usize) -> Result<String> {
    let data: Vec<u8> = db.query_row(
        "SELECT data FROM cols WHERE block=? AND k=?",
        params![block, key],
        |r| r.get(0),
    )?;
    let mut value = None;
    values(&data, 4096, |j, v| {
        if j == i {
            value = Some(v.to_owned());
        }
        Ok(())
    })?;
    value.context("celda inexistente")
}

pub fn rows(db: &Connection, block: i64) -> Result<Vec<Value>> {
    read_rows(db, block, None)
}

// Indexed names include the f prefix. A saved PAN field number depends on the event type.
pub fn project(db: &Connection, block: i64, keys: &HashSet<String>) -> Result<Vec<Value>> {
    static PAN: std::sync::LazyLock<HashMap<String, Vec<String>>> =
        std::sync::LazyLock::new(|| {
            let mut names: HashMap<String, Vec<String>> = HashMap::new();
            for map in firewall::pan_aliases().values() {
                for (old, new) in map {
                    names
                        .entry(format!("f{old}"))
                        .or_default()
                        .push(format!("f{new}"));
                    names
                        .entry(format!("f{new}"))
                        .or_default()
                        .push(format!("f{old}"));
                }
            }
            names
        });
    let mut expanded = keys.clone();
    for key in keys {
        if let Some(names) = PAN.get(key) {
            expanded.extend(names.iter().cloned());
            expanded.extend(["fvendor", "ftype", "ffuture_use"].map(String::from));
        }
    }
    if [
        "fbytes",
        "fbytes_sent",
        "fbytes_received",
        "fduration",
        "fsessionid",
        "fnat_src_ip",
        "fnat_src_port",
        "fnat_dst_ip",
        "fnat_dst_port",
    ]
    .iter()
    .any(|k| expanded.contains(*k))
    {
        expanded.extend(
            [
                "fbytes",
                "fbytes_sent",
                "fbytes_received",
                "fvendor",
                "fmessage_id",
                "fsessionid",
            ]
            .map(String::from),
        );
        expanded.extend(SENT.iter().chain(RECEIVED).map(|name| format!("f{name}")));
    }
    read_rows(db, block, Some(&expanded))
}

fn read_rows(db: &Connection, block: i64, keys: Option<&HashSet<String>>) -> Result<Vec<Value>> {
    let (source, member, first, n): (String, String, i64, i64) = db.query_row(
        "SELECT source,member,first,n FROM blocks WHERE id=?",
        [block],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    ensure!(
        (1..=4096).contains(&n) && first > 0 && first.checked_add(n).is_some(),
        "bloque dañado"
    );
    let n = n as usize;
    let mut rows: Vec<_> = (0..n)
        .map(|i| json!({"ID":first+i as i64,"Source":source,"Member":member,"Fields":{}}))
        .collect();
    let columns = keys.map(serde_json::to_string).transpose()?;
    let mut st = db.prepare_cached(if keys.is_some() {
        "SELECT k,data FROM cols WHERE block=? AND k IN (SELECT value FROM json_each(?2))"
    } else {
        "SELECT k,data FROM cols WHERE block=?"
    })?;
    let mut cols = if let Some(columns) = columns {
        st.query(params![block, columns])?
    } else {
        st.query([block])?
    };
    while let Some(col) = cols.next()? {
        let k = col.get_ref(0)?.as_str()?;
        if k == "ts" {
            continue;
        }
        values(col.get_ref(1)?.as_blob()?, n, |i, v| {
            let row = &mut rows[i];
            match k {
                "raw" => row["Raw"] = json!(v),
                "line" => row["Line"] = json!(v.parse::<i64>()?),
                _ => {
                    if let Some(field) = k.strip_prefix('f') {
                        row["Fields"][field] = json!(v);
                    }
                }
            }
            Ok(())
        })?;
    }
    if keys.is_some_and(|k| k.contains("fsessionid") && !k.contains("raw"))
        && rows.iter().any(|row| needs_asa(&row["Fields"]))
    {
        let data: Vec<u8> = db.query_row(
            "SELECT data FROM cols WHERE block=? AND k='raw'",
            [block],
            |r| r.get(0),
        )?;
        values(&data, n, |i, v| {
            if needs_asa(&rows[i]["Fields"]) {
                rows[i]["Raw"] = json!(v);
            }
            Ok(())
        })?;
    }
    if keys.is_none_or(|k| k.contains("marks")) {
        let mut st =
            db.prepare_cached("SELECT id,category,note FROM marks WHERE id>=? AND id<?")?;
        let mut marks = st.query(params![first, first + n as i64])?;
        while let Some(mark) = marks.next()? {
            let id: i64 = mark.get(0)?;
            rows[(id - first) as usize]["Mark"] = json!({"ID":id,"Category":mark.get::<_,String>(1)?,"Note":mark.get::<_,String>(2)?});
        }
    }
    for row in &mut rows {
        ensure!(
            keys.is_some() || (row["Line"].is_number() && row["Raw"].is_string()),
            "bloque incompleto"
        );
        if keys.is_none_or(|k| k.contains("fvendor")) {
            restore(row);
        }
    }
    Ok(rows)
}

fn needs_asa(f: &Value) -> bool {
    f["vendor"] == "Cisco"
        && s(&f["sessionid"]).is_empty()
        && s(&f["message_id"]).starts_with("30201")
}
fn restore(row: &mut Value) {
    let f = &mut row["Fields"];
    if f["vendor"] == "Palo Alto"
        && f.get("future_use").is_some()
        && let Some(map) = firewall::pan_aliases().get(s(&f["type"]))
    {
        for (old, new) in map {
            if f.get(old).is_some() && (f.get(new).is_none() || f[new] == f[old]) {
                f[new] = f[old].take();
                if let Some(obj) = f.as_object_mut() {
                    obj.remove(old);
                }
            }
        }
    }
    for (name, aliases) in [("bytes_sent", SENT), ("bytes_received", RECEIVED)] {
        if f[name].is_null()
            && let Some(value) = aliases
                .iter()
                .find_map(|&k| f[k].as_str().filter(|x| !x.is_empty()))
            && value.parse::<u64>().is_ok()
        {
            f[name] = json!(value);
        }
    }
    if f["bytes"].is_null()
        && let (Ok(a), Ok(b)) = (
            s(&f["bytes_sent"]).parse::<u64>(),
            s(&f["bytes_received"]).parse::<u64>(),
        )
        && let Some(total) = a.checked_add(b)
    {
        f["bytes"] = json!(total.to_string());
    }
    if needs_asa(f) {
        let mut mapped = HashMap::new();
        firewall::asa_connection(s(&row["Raw"]), &mut mapped);
        for (k, v) in mapped {
            if row["Fields"][&k].is_null() {
                row["Fields"][k] = json!(v);
            }
        }
    }
}

pub(super) fn legacy_names(names: &mut BTreeSet<String>, info: &mut Value) {
    if names.contains("future_use") && names.contains("time_generated") {
        info["PANAliases"] = json!(firewall::pan_aliases());
        for (kind, marker) in [
            ("TRAFFIC", "bytes"),
            ("THREAT", "threatid"),
            ("URL", "threatid"),
            ("SYSTEM", "module"),
            ("CONFIG", "before_change"),
            ("GLOBALPROTECT", "public_ip"),
            ("AUTHENTICATION", "auth_policy"),
            ("DECRYPTION", "src_vm_uuid"),
            ("USERID", "data_source_name"),
            ("HIPMATCH", "hip"),
        ] {
            if names.contains(marker)
                && let Some(map) = firewall::pan_aliases().get(kind)
            {
                for (k, v) in map {
                    if names.len() < 4096 && names.contains(k) {
                        names.insert(v.clone());
                    }
                }
            }
        }
    }
    for (name, aliases) in [("bytes_sent", SENT), ("bytes_received", RECEIVED)] {
        if names.len() < 4096 && aliases.iter().any(|&a| names.contains(a)) {
            names.insert(name.into());
        }
    }
    if names.len() < 4096 && names.contains("bytes_sent") && names.contains("bytes_received") {
        names.insert("bytes".into());
    }
    if names.contains("message_id") && names.contains("src_interface") {
        for k in [
            "sessionid",
            "bytes",
            "duration",
            "nat_src_ip",
            "nat_src_port",
            "nat_dst_ip",
            "nat_dst_port",
        ] {
            if names.len() < 4096 {
                names.insert(k.into());
            }
        }
    }
}

pub(super) fn backfill(db: &Connection) -> Result<()> {
    let mut blocks = db.prepare("SELECT id,first FROM blocks ORDER BY id")?;
    let mut cursor = blocks.query([])?;
    while let Some(block) = cursor.next()? {
        let id = block.get(0)?;
        let first = block.get(1)?;
        let mut stamps = Column::default();
        let mut seconds = Column::default();
        let mut times = Vec::new();
        let mut changed = false;
        for (i, row) in rows(db, id)?.into_iter().enumerate() {
            let f: HashMap<String, String> = serde_json::from_value(row["Fields"].clone())?;
            let zone = ["tz", "timezone"]
                .iter()
                .find_map(|kind| {
                    f.iter()
                        .filter(|(k, v)| {
                            k.eq_ignore_ascii_case(kind) && !matches!(v.as_str(), "" | "-" | "null")
                        })
                        .map(|(_, v)| v.as_str())
                        .min()
                })
                .unwrap_or_default();
            let stamp = s(&row["Fields"]["timestamp"]);
            let mut dated = firewall::timestamp_with_zone(stamp, zone);
            let pan = f.get("vendor").is_some_and(|s| s == "Palo Alto");
            if pan {
                dated = firewall::pan_time(&dated, &f);
                changed |= dated != stamp;
            }
            if f.contains_key("timestamp") || (pan && !dated.is_empty()) {
                stamps.append(i, if pan { &dated } else { stamp });
            }
            let time = event_time(&dated);
            if let Some((sec, _)) = time {
                seconds.append(i, &sec.to_string());
            }
            times.push(time.unwrap_or(UNDATED));
        }
        if changed {
            db.execute("INSERT OR IGNORE INTO fields VALUES('timestamp')", [])?;
            db.execute(
                "INSERT OR REPLACE INTO cols VALUES(?,'ftimestamp',?)",
                params![id, snap::raw::Encoder::new().compress_vec(&stamps.data)?],
            )?;
        }
        let (lo, hi) = bounds(&times);
        db.execute(
            "UPDATE blocks SET lo=?,hi=? WHERE id=?",
            params![lo, hi, id],
        )?;
        db.execute(
            "INSERT OR REPLACE INTO cols VALUES(?,'ts',?)",
            params![id, snap::raw::Encoder::new().compress_vec(&seconds.data)?],
        )?;
        db.execute(
            "DELETE FROM timeline WHERE id>=? AND id<?",
            params![first, first + times.len() as i64],
        )?;
        timeline(db, id, first, &times)?;
    }
    Ok(())
}
