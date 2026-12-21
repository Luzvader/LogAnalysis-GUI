use super::*;
use crate::query;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

fn entry(zip: &mut ZipWriter<File>, name: &str, large: bool) -> Result<()> {
    zip.start_file(name, SimpleFileOptions::default().large_file(large))?;
    Ok(())
}

pub fn export(dir: &Path, db: &Connection, id: &str, out: File) -> Result<File> {
    let tx = db.unchecked_transaction()?;
    let case = read_info(&tx, id)?;
    let marks = case["MarkCount"].as_u64().unwrap_or_default();
    let mut zip = ZipWriter::new(out);
    entry(&mut zip, "manifest.json", false)?;
    serde_json::to_writer(
        &mut zip,
        &json!({"Version":if marks>0{2}else{1},"Case":case}),
    )?;
    if marks > 0 {
        entry(&mut zip, "marks.jsonl", false)?;
        let mut st = tx.prepare("SELECT id,category,note,fingerprint FROM marks ORDER BY id")?;
        let mut cursor = st.query([])?;
        let mut size = 0;
        while let Some(r) = cursor.next()? {
            let record = json!({"ID":r.get::<_,i64>(0)?,"Category":r.get::<_,String>(1)?,"Note":r.get::<_,String>(2)?,"Fingerprint":r.get::<_,String>(3)?});
            let buf = serde_json::to_vec(&record)?;
            size += buf.len() + 1;
            ensure!(size <= 1 << 30, "lista de marcas demasiado grande");
            zip.write_all(&buf)?;
            zip.write_all(b"\n")?;
        }
    }
    tx.commit()?;
    for src in arr(&case["Sources"]) {
        let key = s(&src["ID"]);
        ensure!(valid_id(key), "fuente inválida");
        let path = dir.join(format!("{key}.bin"));
        ensure!(path.symlink_metadata()?.is_file(), "fuente inválida");
        let len = src["Size"].as_u64().context("tamaño inválido")?;
        entry(&mut zip, &format!("sources/{key}"), len >= 4_000_000_000)?;
        let (size, digest) = index::copy_hash(&mut File::open(path)?, &mut zip, len)?;
        ensure!(
            size == len && digest == src["SHA256"],
            "fuente modificada desde la ingesta"
        );
    }
    Ok(zip.finish()?)
}

pub fn import(
    root: &Path,
    r: &mut dyn Read,
    report: &mut dyn FnMut(i64) -> Result<()>,
) -> Result<String> {
    let mut file = tempfile::tempfile_in(root)?;
    let limit = MAX_BYTES + (1 << 30);
    ensure!(
        std::io::copy(&mut r.take(limit + 1), &mut file)? <= limit,
        "paquete superior a 257 GiB"
    );
    file.rewind()?;
    let count = firewall::check_zip_count(&mut file)?;
    ensure!(count <= 10002, "demasiadas fuentes");
    file.rewind()?;
    let mut zip = ZipArchive::new(file)?;
    ensure!(zip.len() == count, "entrada duplicada");
    let mut bytes = Vec::new();
    zip.by_name("manifest.json")?
        .take((16 << 20) + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 16 << 20, "manifiesto demasiado grande");
    let manifest: Value = serde_json::from_slice(&bytes)?;
    let version = manifest["Version"].as_u64().unwrap_or_default();
    let case = &manifest["Case"];
    ensure!(
        case.is_object() && (case["Sources"].is_null() || case["Sources"].is_array()),
        "lista de fuentes no válida"
    );
    ensure!(
        case["MarkCount"].is_null() || case["MarkCount"].is_u64(),
        "recuento de marcas no válido"
    );
    let sources = arr(&case["Sources"]);
    ensure!(
        matches!(version, 1 | 2)
            && count == sources.len() + version as usize
            && sources.len() <= 10000,
        "paquete no compatible"
    );
    let marks = case["MarkCount"].as_u64().unwrap_or_default();
    ensure!(
        (version == 1 && marks == 0)
            || (version == 2 && marks > 0 && zip.by_name("marks.jsonl")?.size() <= 1 << 30),
        "lista de marcas no válida"
    );
    let mut view = case["View"].clone();
    view::filters(&mut view, |f| {
        if !s(&f["Rule"]).is_empty() {
            f["PendingRule"] = f["Rule"].take();
            f["Rule"] = json!("");
        }
        Ok(())
    })?;
    create_with(root, s(&case["Name"]), view.clone(), |dir, db| {
        let mut remap = HashMap::new();
        let mut processed = 0;
        for src in sources {
            let id = s(&src["ID"]);
            ensure!(
                valid_id(id) && !remap.contains_key(id),
                "fuente o tamaño no válido"
            );
            let mut item = zip.by_name(&format!("sources/{id}"))?;
            let len = item.size();
            let sha = s(&src["SHA256"]);
            ensure!(
                len == src["Size"]
                    && sha.len() == 64
                    && len <= MAX_BYTES
                    && src["Name"].is_string(),
                "fuente o tamaño no válido"
            );
            let added = add(
                dir,
                db,
                s(&src["Name"]),
                &mut item,
                Some((sha, len)),
                &mut |n| report(processed + n),
            )?;
            processed += added["Count"].as_i64().unwrap_or_default();
            remap.insert(id, added["ID"].clone());
        }
        let replace = |v: &mut Value| -> Result<()> {
            ensure!(v.is_object(), "referencia no válida");
            v["Source"] = remap.get(s(&v["Source"])).cloned().unwrap_or(json!(""));
            Ok(())
        };
        view::filters(&mut view, |f| {
            if f.is_null() {
                return Ok(());
            }
            replace(f)?;
            if f["Source"] == "" {
                f["Member"] = json!("");
            }
            if let Some(offsets) = f["Offsets"].as_array_mut() {
                for o in offsets {
                    replace(o)?;
                }
            }
            if !f["Correlation"].is_null() {
                replace(&mut f["Correlation"])?;
            }
            Ok(())
        })?;
        if version == 2 {
            let tx = db.transaction()?;
            let mut input = BufReader::new(zip.by_name("marks.jsonl")?);
            let mut last = 0;
            let mut line = Vec::new();
            for _ in 0..marks {
                line.clear();
                let n = (&mut input).take(65537).read_until(b'\n', &mut line)?;
                ensure!((1..=65536).contains(&n), "registro de marcas incompleto");
                let mark: Value = serde_json::from_slice(&line)?;
                let id = mark["ID"].as_i64().unwrap_or_default();
                let hash = s(&mark["Fingerprint"]);
                ensure!(id > last && hash.len() == 64, "marca dañada o duplicada");
                put_mark(&tx, &mark, Some(hash))?;
                last = id;
            }
            ensure!(
                input.fill_buf()?.is_empty(),
                "contenido inesperado al final de las marcas"
            );
            tx.commit()?;
        }
        save(db, &json!({"View":view}))?;
        Ok(())
    })
}

pub fn selection(db: &Connection, f: &Value, out: File) -> Result<File> {
    const KEYS: &[&str] = &[
        "Marked",
        "Category",
        "Text",
        "Source",
        "Rule",
        "Member",
        "Session",
        "PendingRule",
        "Conditions",
        "Blocked",
        "TimeField",
        "Zone",
        "Exclusive",
        "Offsets",
        "Correlation",
        "Equals",
        "From",
        "To",
    ];
    ensure!(
        f.as_object()
            .is_some_and(|obj| obj.keys().all(|k| KEYS.contains(&k.as_str()))),
        "filtro de exportación no válido"
    );
    let tx = db.unchecked_transaction()?;
    let mut zip = ZipWriter::new(out);
    entry(&mut zip, "eventos.jsonl", true)?;
    let mut used = BTreeSet::from([
        s(&f["Source"]).to_owned(),
        s(&f["Correlation"]["Source"]).to_owned(),
    ]);
    for offset in arr(&f["Offsets"]) {
        used.insert(s(&offset["Source"]).to_owned());
    }
    let mut total = 0_i64;
    query::selection(&tx, f, &mut |row| {
        used.insert(s(&row["Source"]).to_owned());
        serde_json::to_writer(&mut zip, &row)?;
        zip.write_all(b"\n")?;
        total += 1;
        Ok(())
    })?;
    let mut sources = sources(&tx)?;
    sources.retain(|src| used.contains(s(&src["ID"])));
    let mut meta = json!({"Filter":f,"Order":"ingest","Total":total,"Sources":sources});
    if !s(&f["Blocked"]).is_empty() {
        meta["BlockActions"] = query::block_actions();
    }
    entry(&mut zip, "criterios.json", false)?;
    serde_json::to_writer(&mut zip, &meta)?;
    tx.commit()?;
    Ok(zip.finish()?)
}
