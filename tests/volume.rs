//! Fixed synthetic input. Run with cargo test --release --test volume -- --nocapture.
use anyhow::Result;
use loganalysis::{analysis, db, query};
use serde_json::json;
use std::{io::Read, time::Instant};

#[test]
fn repeated_firewall_records() -> Result<()> {
    let count = match std::env::var("LOGANALYSIS_BENCH_ROWS") {
        Ok(n) => n.parse::<u64>()?,
        Err(_) => 8193,
    };
    assert!((10..=10_485_760).contains(&count));
    let dir = tempfile::tempdir()?;
    let id = db::create(dir.path(), "Volumen sintético")?;
    let folder = dir.path().join(&id);
    let mut db = db::open(dir.path(), &id)?;
    let prefix = "devid=FGT-QA timestamp=2026-03-04T11:22:33Z action=deny srcip=192.0.2.1 dstip=198.51.100.1 dstport=443 proto=6 msg=";
    let record = format!("{}{}\n", prefix, "A".repeat(2047 - prefix.len()));
    assert_eq!(record.len(), 2048);
    let mut staged = 0;
    let now = Instant::now();
    let mut payload = Repeat {
        record: record.as_bytes(),
        offset: 0,
    }
    .take(count * 2048);
    let src = db::add(
        &folder,
        &mut db,
        "firewall.log",
        &mut payload,
        None,
        &mut |n| {
            staged = n;
            Ok(())
        },
    )?;
    let ingest = now.elapsed();
    assert_eq!(staged, count as i64);
    assert_eq!(src["Size"], count * 2048);
    let start = Instant::now();
    let page = query::search(&db, &json!({"After":count-10,"Order":"chronological"}))?;
    assert_eq!(page["Rows"].as_array().unwrap().len(), 10);
    assert_eq!(page["Rows"][9]["ID"], count);
    let page_time = start.elapsed();
    let start = Instant::now();
    let summary = query::summary(&db, &json!({"Charts":["src_ip"]}))?;
    assert_eq!(summary["Counts"]["src_ip"]["192.0.2.1"], count);
    let summary_time = start.elapsed();
    println!(
        "filas={count} bytes={} ingesta={ingest:?} página={page_time:?} resumen={summary_time:?}",
        count * 2048
    );
    for (kind, source) in [
        (
            "sigma",
            "title: Test\nlogsource:\n  category: firewall\ndetection:\n  selected:\n    action: deny\n    dst_port: 443\n  condition: selected",
        ),
        (
            "yara",
            r#"rule Test { strings: $d="action=deny" condition: $d }"#,
        ),
    ] {
        let start = Instant::now();
        let hits = analysis::handle(
            "run",
            dir.path(),
            &id,
            &json!({"Rule":{"Name":kind,"Kind":kind,"Source":source}}),
            false,
        )?;
        assert_eq!(hits, count);
        println!("{kind}={:?} aciertos={hits}", start.elapsed());
        assert_eq!(
            query::summary(&db, &json!({"Filter":{"Rule":kind}}))?["Total"],
            count
        );
    }
    Ok(())
}

struct Repeat<'a> {
    record: &'a [u8],
    offset: usize,
}
impl Read for Repeat<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.record.len() - self.offset);
        buf[..n].copy_from_slice(&self.record[self.offset..self.offset + n]);
        self.offset = (self.offset + n) % self.record.len();
        Ok(n)
    }
}
