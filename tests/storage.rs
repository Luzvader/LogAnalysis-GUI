//! Public storage API, independent connections and synthetic cases only.
use anyhow::{Result, bail};
use loganalysis::{db, query};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Cursor, Read, Write},
    path::Path,
    sync::Barrier,
    thread,
};
use tempfile::{tempdir, tempfile};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

const EVENTS: &str = "{\"action\":\"deny\",\"seq\":\"1\"}\n{\"action\":\"allow\",\"seq\":\"2\"}\n";

fn add(dir: &Path, db: &mut Connection, name: &str, data: &str) -> Result<Value> {
    db::add(dir, db, name, &mut data.as_bytes(), None, &mut |_| Ok(()))
}

#[test]
fn cancel_after_first_block_rolls_back_columns_timeline_and_original() -> Result<()> {
    let root = tempdir()?;
    let id = db::create(root.path(), "Cancelación")?;
    let dir = root.path().join(&id);
    let mut writer = db::open(root.path(), &id)?;
    let first = add(&dir, &mut writer, "initial.jsonl", EVENTS)?;
    let reader = db::open(root.path(), &id)?;
    let before = db::info(&reader, &id)?;
    let counts = || -> rusqlite::Result<[i64; 3]> {
        reader.query_row(
            "SELECT (SELECT count(*) FROM blocks),
                    (SELECT count(*) FROM cols),
                    (SELECT count(*) FROM timeline)",
            [],
            |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?]),
        )
    };
    let initial = counts()?;
    let files = || {
        fs::read_dir(&dir)?
            .map(|e| e.map(|item| item.file_name()))
            .collect::<std::io::Result<std::collections::BTreeSet<_>>>()
    };
    let original_files = files()?;
    let staged = "{\"staged\":\"not committed\"}\n".repeat(4097);
    let mut progress = Vec::new();
    let result = db::add(
        &dir,
        &mut writer,
        "cancelled.jsonl",
        &mut staged.as_bytes(),
        None,
        &mut |n| {
            progress.push(n);
            assert_eq!(db::info(&reader, &id)?, before);
            assert_eq!(counts()?, initial);
            bail!("cancelación sintética")
        },
    );
    let error = result.unwrap_err();
    assert!(
        error
            .chain()
            .any(|e| e.to_string() == "cancelación sintética"),
        "{error:#}, progress {progress:?}"
    );
    assert_eq!(progress, [4096]);
    assert!(writer.is_autocommit());
    assert_eq!(files()?, original_files);
    assert_eq!(counts()?, initial);
    assert_eq!(db::info(&reader, &id)?, before);
    assert_eq!(
        fs::read_to_string(dir.join(format!("{}.bin", first["ID"].as_str().unwrap())))?,
        EVENTS
    );
    add(&dir, &mut writer, "after.jsonl", r#"{"seq":"3"}"#)?;
    let page = query::search(&reader, &json!({"After":2}))?;
    assert_eq!(page["Rows"][0]["ID"], 3);
    assert_eq!(page["Rows"][0]["Fields"]["seq"], "3");
    Ok(())
}

#[test]
fn concurrent_patches_reject_stale_values_and_keep_marks() -> Result<()> {
    let root = tempdir()?;
    let id = db::create(root.path(), "Concurrencia")?;
    let mut db = db::open(root.path(), &id)?;
    add(&root.path().join(&id), &mut db, "events.jsonl", EVENTS)?;
    db::save(
        &mut db,
        &json!({"View":{"Notes":"persistir","Columns":["action"],"Filter":{"Equals":{"action":"before"}}}}),
    )?;
    let connections = (0..5)
        .map(|_| db::open(root.path(), &id))
        .collect::<Result<Vec<_>>>()?;
    let gate = Barrier::new(connections.len());
    let replies = thread::scope(|scope| {
        let workers = connections.into_iter().enumerate().map(|(i, mut connection)| {
            let gate = &gate;
            scope.spawn(move || {
                gate.wait();
                if i>=3 {
                    let mark=json!({"ID":i-2,"Category":"revisar","Note":format!("nota-{i}")});
                    return db::mark(&mut connection, &mark);
                }
                let change=if i==2 {
                    json!({"Columns":{"Before":["action"],"After":["action","seq"]}})
                }else {
                    let action=["allow","deny"][i];
                    json!({"TabID":"principal","Equals":{"action":{"Before":"before","After":action}}})
                };
                db::save(&mut connection,&json!({"ViewChange":change}))
            })
        }).collect::<Vec<_>>();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    let changes = &replies[..2];
    assert_eq!(changes.iter().filter(|r| r.is_ok()).count(), 1);
    let conflict = changes.iter().find_map(|r| r.as_ref().err()).unwrap();
    assert!(conflict.to_string().contains("vista guardada ha cambiado"));
    for response in &replies[2..] {
        assert!(response.is_ok(), "{response:?}");
    }
    let saved = db::info(&db, &id)?;
    let view = &saved["View"];
    let winner = changes.iter().find_map(|r| r.as_ref().ok()).unwrap();
    assert_eq!(view["Filter"], winner["Filter"]);
    assert_eq!(view["Columns"], json!(["action", "seq"]));
    assert_eq!(view["Notes"], "persistir");
    assert_eq!(saved["MarkCount"], 2);
    let marked = query::search(&db, &json!({"Filter":{"Marked":true}}))?;
    assert_eq!(marked["Rows"][0]["Mark"]["Note"], "nota-3");
    assert_eq!(marked["Rows"][1]["Mark"]["Note"], "nota-4");
    Ok(())
}

fn package(entries: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        zip.start_file(*name, SimpleFileOptions::default())?;
        zip.write_all(data)?;
    }
    Ok(zip.finish()?.into_inner())
}

#[test]
fn malformed_zip_and_invalid_manifest_are_not_published() -> Result<()> {
    let root = tempdir()?;
    let malformed = package(&[(
        "manifest.json",
        br#"{"Version":1,"Case":{"Name":"Invalid","View":{},"Sources":{}}}"#,
    )])?;
    for (name, mut bytes) in [
        ("truncated", &malformed[..malformed.len() - 12]),
        ("Sources object", malformed.as_slice()),
    ] {
        assert!(
            db::import(root.path(), &mut bytes, &mut |_| Ok(())).is_err(),
            "{name}"
        );
        assert_eq!(fs::read_dir(root.path())?.count(), 0);
    }
    // Empty v1 cases used null for the source list.
    let empty = package(&[(
        "manifest.json",
        br#"{"Version":1,"Case":{"Name":"Legacy","View":{},"Sources":null}}"#,
    )])?;
    let id = db::import(root.path(), &mut empty.as_slice(), &mut |_| Ok(()))?;
    assert_eq!(db::info(&db::open(root.path(), &id)?, &id)?["Total"], 0);
    Ok(())
}

#[test]
fn failed_restore_removes_staged_sources_and_marks() -> Result<()> {
    let root = tempdir()?;
    let id = db::create(root.path(), "Restauración")?;
    let mut db = db::open(root.path(), &id)?;
    let dir = root.path().join(&id);
    let first = add(&dir, &mut db, "a.jsonl", EVENTS)?;
    let second = add(&dir, &mut db, "b.jsonl", EVENTS)?;
    db::mark(
        &mut db,
        &json!({"ID":2,"Category":"contexto","Note":"original"}),
    )?;
    let before = db::info(&db, &id)?;
    let mut zip = ZipArchive::new(db::export(&dir, &db, &id, tempfile()?)?)?;
    let mut manifest = Vec::new();
    zip.by_name("manifest.json")?.read_to_end(&mut manifest)?;
    let mark: Value = serde_json::from_reader(zip.by_name("marks.jsonl")?)?;
    let a = format!("sources/{}", first["ID"].as_str().unwrap());
    let b = format!("sources/{}", second["ID"].as_str().unwrap());
    for corrupt_source in [true, false] {
        let mut user_mark = mark.clone();
        let data = if corrupt_source {
            EVENTS.replace("deny", "drop")
        } else {
            user_mark["Fingerprint"] = "0".repeat(64).into();
            EVENTS.to_owned()
        };
        let bytes = package(&[
            ("manifest.json", &manifest),
            ("marks.jsonl", &serde_json::to_vec(&user_mark)?),
            (&a, EVENTS.as_bytes()),
            (&b, data.as_bytes()),
        ])?;
        let mut progress = Vec::new();
        let error = db::import(root.path(), &mut bytes.as_slice(), &mut |n| {
            progress.push(n);
            Ok(())
        })
        .unwrap_err();
        if corrupt_source {
            assert!(error.to_string().contains("SHA-256"), "{error}");
            assert_eq!(progress, [2]);
        } else {
            assert!(error.to_string().contains("marca"), "{error}");
            assert_eq!(progress, [2, 4]);
        }
        assert_eq!(fs::read_dir(root.path())?.count(), 1);
        assert_eq!(db::info(&db, &id)?, before);
    }
    Ok(())
}

#[test]
fn selection_zip_excludes_notes_full_view_and_unrelated_sources() -> Result<()> {
    let root = tempdir()?;
    let id = db::create(root.path(), "Selección")?;
    let dir = root.path().join(&id);
    let mut db = db::open(root.path(), &id)?;
    let source = add(&dir, &mut db, "chosen.jsonl", EVENTS)?;
    add(
        &dir,
        &mut db,
        "private-source.jsonl",
        r#"{"action":"deny","seq":"private-event"}"#,
    )?;
    db::save(
        &mut db,
        &json!({"View":{"Notes":"private-case","Filter":{},"Rules":[{"Name":"private-rule"}]}}),
    )?;
    db::mark(
        &mut db,
        &json!({"ID":1,"Category":"private-category","Note":"private-note"}),
    )?;
    for unknown in [
        json!({"Markd":true}),
        json!({"Conditions":[{"Field":"action","Op":"in","Values":["deny"],"Negate":true}]}),
        json!({"Offsets":[{"Source":source["ID"],"Seconds":10,"Until":1}]}),
        json!({"Correlation":{"Source":source["ID"],"Origin":1,"Line":1,"Sensor":"other"}}),
    ] {
        assert!(db::selection(&db, &unknown, tempfile()?).is_err());
    }
    let filter = json!({"Marked":true,"Equals":{"action":"deny"}});
    let mut zip = ZipArchive::new(db::selection(&db, &filter, tempfile()?)?)?;
    assert_eq!(zip.len(), 2);
    let mut events = String::new();
    zip.by_name("eventos.jsonl")?.read_to_string(&mut events)?;
    let mut criteria = String::new();
    zip.by_name("criterios.json")?
        .read_to_string(&mut criteria)?;
    assert!(!events.contains("private-") && !criteria.contains("private-"));
    let event: Value = serde_json::from_str(&events)?;
    assert_eq!(event["ID"], 1);
    assert_eq!(event["Raw"], EVENTS.lines().next().unwrap());
    assert_eq!(event["Source"], source["ID"]);
    assert!(event.get("Mark").is_none());
    let meta: Value = serde_json::from_str(&criteria)?;
    assert_eq!(
        meta,
        json!({"Filter":filter,"Order":"ingest","Total":1,"Sources":[source]})
    );
    Ok(())
}
