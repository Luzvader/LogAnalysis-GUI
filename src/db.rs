mod codec;
mod index;
mod transfer;
mod view;
use crate::firewall;
use anyhow::{Context, Result, ensure};
pub use index::{add, event_time, project, rows};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    io::{Read, Write},
    path::Path,
    time::Duration,
};
pub use transfer::{export, import, selection};
pub use view::save;

const MAX_BYTES: u64 = 256 << 30;
const EXTRA:&str="
CREATE TABLE IF NOT EXISTS marks(id INTEGER PRIMARY KEY, category TEXT NOT NULL, note TEXT NOT NULL, fingerprint TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS timeline(id INTEGER PRIMARY KEY, block INTEGER NOT NULL, sec INTEGER NOT NULL, nano INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS timeline_order ON timeline(sec,nano,id);
CREATE TABLE IF NOT EXISTS timeline_complete(ok INTEGER PRIMARY KEY);";
const SCHEMA:&str="
PRAGMA journal_mode=WAL;
CREATE TABLE info(name TEXT, created TEXT, view BLOB);
CREATE TABLE sources(id TEXT PRIMARY KEY, name TEXT, sha TEXT, size INTEGER, n INTEGER);
CREATE TABLE fields(name TEXT PRIMARY KEY);
CREATE TABLE blocks(id INTEGER PRIMARY KEY, source TEXT, member TEXT, first INTEGER,n INTEGER,lo INTEGER,hi INTEGER);
CREATE TABLE cols(block INTEGER,k TEXT,data BLOB,PRIMARY KEY(block,k)) WITHOUT ROWID;
CREATE TABLE matches(rule TEXT,block INTEGER,mask BLOB,PRIMARY KEY(rule,block)) WITHOUT ROWID;
CREATE TABLE runs(rule TEXT PRIMARY KEY, upto INTEGER,count INTEGER);";

pub fn new_id() -> String {
    data_encoding::BASE32_NOPAD
        .encode(&rand::random::<[u8; 16]>())
        .to_ascii_lowercase()
}
fn valid_id(id: &str) -> bool {
    id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}
fn s(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}
fn arr(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn connection(path: &Path, create: bool) -> Result<Connection> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let db = Connection::open_with_flags(path, flags)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch("PRAGMA foreign_keys=ON;PRAGMA cache_size=-16384;")?;
    if create {
        db.execute_batch(SCHEMA)?;
    }
    db.execute_batch(EXTRA)?;
    if create {
        db.execute("INSERT INTO timeline_complete VALUES(2)", [])?;
    }
    Ok(db)
}

pub fn open(root: &Path, id: &str) -> Result<Connection> {
    ensure!(valid_id(id), "identificador de caso inválido");
    let dir = root.join(id);
    let path = dir.join("index.db");
    ensure!(
        dir.symlink_metadata()?.is_dir() && path.symlink_metadata()?.is_file(),
        "caso inválido"
    );
    connection(&path, false)
}

pub fn ensure_timeline(db: &mut Connection) -> Result<()> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM timeline_complete WHERE ok=2)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx.execute("INSERT OR IGNORE INTO timeline_complete VALUES(2)", [])? != 0 {
        index::backfill(&tx)?;
    }
    tx.commit()?;
    Ok(())
}

pub fn create(root: &Path, name: &str) -> Result<String> {
    create_with(
        root,
        name,
        json!({"Notes":"","Filter":{},"Raw":false}),
        |_, _| Ok(()),
    )
}
fn create_with(
    root: &Path,
    name: &str,
    mut view: Value,
    load: impl FnOnce(&Path, &mut Connection) -> Result<()>,
) -> Result<String> {
    let name = name.trim();
    ensure!(
        !name.is_empty() && name.len() <= 240,
        "nombre vacío o demasiado largo"
    );
    let data = view::encode(&mut view)?;
    let dir = tempfile::Builder::new().prefix(".new-").tempdir_in(root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    }
    let mut db = connection(&dir.path().join("index.db"), true)?;
    db.execute(
        "INSERT INTO info VALUES(?,?,?)",
        params![
            name,
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            data
        ],
    )?;
    load(dir.path(), &mut db)?;
    db.close().map_err(|(_, err)| err)?;
    let id = new_id();
    fs::rename(dir.path(), root.join(&id))?;
    Ok(id)
}

fn sources(db: &Connection) -> Result<Vec<Value>> {
    let mut st = db.prepare("SELECT id,name,sha,size,n FROM sources ORDER BY rowid")?;
    let result=st.query_map([],|r|Ok(json!({"ID":r.get::<_,String>(0)?,"Name":r.get::<_,String>(1)?,"SHA256":r.get::<_,String>(2)?,"Size":r.get::<_,i64>(3)?,"Count":r.get::<_,i64>(4)?})))?;
    Ok(result.collect::<rusqlite::Result<_>>()?)
}

fn fields(db: &Connection) -> Result<BTreeSet<String>> {
    Ok(db
        .prepare("SELECT name FROM fields")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

pub fn info(db: &Connection, id: &str) -> Result<Value> {
    let tx = db.unchecked_transaction()?;
    let result = read_info(&tx, id)?;
    tx.commit()?;
    Ok(result)
}
fn read_info(db: &Connection, id: &str) -> Result<Value> {
    let (name, created, data): (String, String, Vec<u8>) =
        db.query_row("SELECT name,created,view FROM info", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    let sources = sources(db)?;
    let total: i64 = sources.iter().filter_map(|src| src["Count"].as_i64()).sum();
    let mut view: Value = serde_json::from_slice(&data)?;
    let mut stale = false;
    view::filters(&mut view, |f| {
        stale |= view::stale(db, f)?;
        Ok(())
    })?;
    let mut info = mark_summary(db)?;
    let mut names = fields(db)?;
    index::legacy_names(&mut names, &mut info);
    info.as_object_mut().context("resumen inválido")?.extend([
        ("Name".into(), json!(name)),
        ("Created".into(), json!(created)),
        ("ID".into(), json!(id)),
        ("View".into(), view),
        ("Sources".into(), Value::Array(sources)),
        ("Fields".into(), json!(names)),
        ("Total".into(), json!(total)),
        ("StaleRule".into(), json!(stale)),
    ]);
    Ok(info)
}

pub fn list(root: &Path) -> Result<Vec<Value>> {
    let mut cases = Vec::new();
    for dir in fs::read_dir(root)? {
        let dir = dir?;
        let id = dir.file_name().to_string_lossy().into_owned();
        if !dir.file_type()?.is_dir() || !valid_id(&id) {
            continue;
        }
        let db = open(root, &id)?;
        let case=db.query_row("SELECT name,created,(SELECT COUNT(*) FROM marks),(SELECT COALESCE(SUM(n),0) FROM sources) FROM info",[],|r|Ok(json!({"ID":id,"Name":r.get::<_,String>(0)?,"Created":r.get::<_,String>(1)?,"MarkCount":r.get::<_,i64>(2)?,"Total":r.get::<_,i64>(3)?})))?;
        cases.push(case);
    }
    cases.sort_by(|a, b| s(&a["ID"]).cmp(s(&b["ID"])));
    Ok(cases)
}

pub fn members(db: &Connection, source: &str) -> Result<Value> {
    let mut st=db.prepare("SELECT member,SUM(n) FROM blocks WHERE source=? AND member<>'' GROUP BY member ORDER BY member")?;
    let rows = st.query_map([source], |r| {
        Ok(json!({"Name":r.get::<_,String>(0)?,"Count":r.get::<_,i64>(1)?}))
    })?;
    Ok(Value::Array(rows.collect::<rusqlite::Result<_>>()?))
}

fn mark_summary(db: &Connection) -> Result<Value> {
    let mut st = db.prepare("SELECT category,COUNT(*) FROM marks GROUP BY category")?;
    let categories = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<HashMap<_, _>>>()?;
    Ok(json!({"MarkCount":categories.values().sum::<i64>(),"Categories":categories}))
}

fn put_mark(db: &Connection, mark: &Value, expected: Option<&str>) -> Result<()> {
    let id = mark["ID"].as_i64().unwrap_or_default();
    ensure!(
        ["Category", "Note"]
            .iter()
            .all(|&k| mark[k].is_null() || mark[k].is_string()),
        "marca no válida"
    );
    let category = s(&mark["Category"]);
    let note = s(&mark["Note"]);
    if id > 0 && expected.is_none() && category.is_empty() && note.is_empty() {
        db.execute("DELETE FROM marks WHERE id=?", [id])?;
        return Ok(());
    }
    let category = category.trim();
    ensure!(
        id > 0
            && !category.is_empty()
            && category.len() <= 96
            && note.len() <= 4096
            && !category.contains(['\0', '\n', '\r']),
        "revisa la categoría y la nota del evento"
    );
    let (block,first,member,sha):(i64,i64,String,String)=db.query_row("SELECT b.id,first,member,sha FROM blocks b JOIN sources s ON s.id=b.source WHERE first<=?1 AND first+b.n>?1 ORDER BY b.id DESC LIMIT 1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).context("evento inexistente")?;
    let line = index::cell(db, block, "line", (id - first) as usize)?;
    let raw = index::cell(db, block, "raw", (id - first) as usize)?;
    let hash = format!(
        "{:x}",
        Sha256::digest(format!("{id}\0{sha}\0{member}\0{line}\0{raw}"))
    );
    ensure!(
        expected.is_none_or(|v| v == hash),
        "la marca del evento {id} no coincide con la fuente"
    );
    db.execute(
        "INSERT OR REPLACE INTO marks VALUES(?,?,?,?)",
        params![id, category, note, hash],
    )?;
    Ok(())
}
pub fn mark(db: &mut Connection, mark: &Value) -> Result<Value> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    put_mark(&tx, mark, None)?;
    let summary = mark_summary(&tx)?;
    tx.commit()?;
    Ok(summary)
}
