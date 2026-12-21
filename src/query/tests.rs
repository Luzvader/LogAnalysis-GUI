use super::*;
use crate::db;

fn case(data: &str, run: impl FnOnce(&mut Connection, &Value) -> Result<()>) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let id = db::create(dir.path(), "Prueba de consulta")?;
    let mut db = db::open(dir.path(), &id)?;
    let source = db::add(
        &dir.path().join(id),
        &mut db,
        "source.jsonl",
        &mut data.as_bytes(),
        None,
        &mut |_| Ok(()),
    )?;
    run(&mut db, &source["ID"])
}

fn page_ids(db: &Connection, f: &Value, order: &str) -> Result<Vec<i64>> {
    let mut ids = Vec::new();
    loop {
        let q = json!({"Filter":f,"Order":order,"After":ids.last().copied().unwrap_or_default(),"Limit":1});
        let p = search(db, &q)?;
        if let Some(id) = p["Rows"][0]["ID"].as_i64() {
            assert!(!ids.contains(&id));
            ids.push(id);
        }
        if p["More"] != true {
            return Ok(ids);
        }
        assert_eq!(p["Rows"].as_array().unwrap().len(), 1);
    }
}
fn check(db: &Connection, f: Value, chronological: &[i64]) -> Result<()> {
    let s = summary(db, &json!({"Filter":f}))?;
    assert_eq!(s["Total"], chronological.len());
    assert_eq!(
        s["Bins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_i64().unwrap())
            .sum::<i64>()
            + s["Undated"].as_i64().unwrap(),
        chronological.len() as i64
    );
    assert_eq!(coverage(db, &f, &[])?["Total"], s["Total"]);
    assert_eq!(page_ids(db, &f, "chronological")?, chronological);
    let mut ingest = chronological.to_vec();
    ingest.sort_unstable();
    assert_eq!(page_ids(db, &f, "ingest")?, ingest);
    let mut ids = Vec::new();
    selection(db, &f, &mut |event| {
        assert!(event.get("Mark").is_none());
        ids.push(event["ID"].as_i64().unwrap());
        Ok(())
    })?;
    assert_eq!(ids, ingest);
    Ok(())
}

#[test]
fn exact_conditions_missing_fields_and_marks() -> Result<()> {
    case(
        r#"{"vendor":"Palo Alto","timestamp":"2026-02-13T04:05:06Z","action":"deny","bytes":"9007199254740993"}
{"vendor":"Palo Alto","action":"drop","bytes":"9007199254740992"}
{"vendor":"Sophos","action":"Denied","bytes":"0","timestamp":"2026-02-13T04:05:05Z"}
{"action":"","blocked":"yes","bytes":"20.25","timestamp":"invalid"}
{"bytes":"-0.125"}
"#,
        |db, _| {
            check(db, json!({"Blocked":"all"}), &[3, 1, 2])?;
            check(
                db,
                json!({"Blocked":"Palo Alto","Conditions":[{"Field":"action","Op":"in","Values":["drop","block"]}]}),
                &[2],
            )?;
            check(
                db,
                json!({"Conditions":[{"Field":"bytes","Op":">","Values":["9007199254740992"]}]}),
                &[1],
            )?;
            check(
                db,
                json!({"Conditions":[{"Field":"bytes","Op":"between","Values":["-0.125","20.250"]}]}),
                &[3, 4, 5],
            )?;
            check(db, json!({"Equals":{"action":""}}), &[4])?;
            check(db, json!({"Text":"dEnIeD"}), &[3])?;
            let c = coverage(db, &json!({}), &["action|blocked".into(), "raw".into()])?;
            assert_eq!(c["Fields"]["timestamp"]["Unusable"], 1);
            assert_eq!(
                c["Fields"]["action"],
                json!({"NonEmpty":3,"Empty":1,"Absent":1,"Unusable":0})
            );
            assert_eq!(c["Fields"]["action|blocked"]["NonEmpty"], 4);
            assert_eq!(c["Fields"]["raw"]["NonEmpty"], 5);
            db::mark(db, &json!({"ID":2,"Category":"revisar","Note":"privada"}))?;
            check(db, json!({"Category":"revisar"}), &[2])?;
            db.execute_batch("INSERT INTO runs VALUES('r',5,2); INSERT INTO matches VALUES ('r',1,X'0101000000');")?;
            check(db, json!({"Rule":"r","Marked":true}), &[2])?;
            db.execute_batch("UPDATE runs SET upto=4")?;
            assert!(summary(db, &json!({"Filter":{"Rule":"r"}})).is_err());
            Ok(())
        },
    )
}

#[test]
fn chronology_corrections_and_correlation() -> Result<()> {
    case(
        r#"{"vendor":"Palo Alto","type":"TRAFFIC","subtype":"end","timestamp":"2026-11-19T02:07:18Z","start":"2026-11-19T01:58:12Z","sessionid":"1001","src_ip":"192.0.2.1","src_port":"44321","dst_ip":"192.0.2.2","dst_port":"445","protocol":"tcp","natsrc":"192.0.2.3","natsport":"55555"}
{"timestamp":"2026-11-19T02:07:18.01Z","start":"2026-11-19T02:00:00Z","sessionid":"1002","src_ip":"192.0.2.3","src_port":"55555","dst_ip":"192.0.2.2","dst_port":"445","protocol":"6"}
{"timestamp":"2026-11-19T02:07:18.001Z","start":"2026-11-19T01:56:00Z","sessionid":"1001","src_ip":"192.0.2.2","src_port":"445","dst_ip":"::ffff:192.0.2.1","dst_port":"44321","protocol":"tcp"}
{"timestamp":"2026-11-19T02:08:26Z","sessionid":"1001","src_ip":"192.0.2.1","src_port":"44321","dst_ip":"192.0.2.2","dst_port":"445","protocol":"tcp"}
"#,
        |db, source| {
            let bound = db::event_time("2026-11-19T02:00:00Z").unwrap().0;
            check(db, json!({"TimeField":"start"}), &[3, 1, 2, 4])?;
            let clock = json!({"TimeField":"start","From":bound-107,"To":bound,"Exclusive":true,"Zone":"+01:00","Offsets":[{"Source":source,"To":bound,"Seconds":1}]});
            check(db, clock.clone(), &[1])?;
            let p = search(db, &json!({"Filter":clock}))?;
            assert_eq!(p["Rows"][0]["SelectedTime"], bound - 107);
            assert_eq!(p["Rows"][0]["Fields"]["start"], "2026-11-19T01:58:12Z");
            let mut f = json!({"Correlation":{"Origin":1,"Source":source,"Line":1,"Seconds":60,"NAT":true}});
            check(db, f.clone(), &[1, 3, 2])?;
            let s = summary(db, &json!({"Filter":f}))?;
            assert_eq!(
                s["Correlation"],
                json!({"Sources":1,"MissingSession":0,"MissingProtocol":0,"MultipleSessions":true,"IncludesOrigin":true})
            );
            f["Correlation"]["Session"] = true.into();
            check(db, f.clone(), &[1, 3])?;
            f["Correlation"]["Line"] = 2.into();
            assert!(search(db, &json!({"Filter":f})).is_err());
            Ok(())
        },
    )
}

#[test]
fn sessions_sensors_duplicates_and_directional_volume() -> Result<()> {
    case(
        r#"{"vendor":"Sophos","device_name":"A","connevent":"Start","src_ip":"192.0.2.1","dst_ip":"198.51.100.1","bytes":"0"}
{"vendor":"Sophos","device_name":"A","connevent":"Stop","src_ip":"192.0.2.1","dst_ip":"198.51.100.1","sent_bytes":"18446744073709551614","recv_bytes":"1"}
{"vendor":"Sophos","device_name":"A","connevent":"Stop","src_ip":"192.0.2.1","dst_ip":"198.51.100.1","sent_bytes":"18446744073709551614","recv_bytes":"1"}
{"vendor":"Sophos","device_name":"A","connevent":"Stop","src_ip":"::ffff:192.0.2.1","dst_ip":"198.51.100.1","sent_bytes":"5","recv_bytes":"0"}
{"vendor":"Sophos","device_name":"B","connevent":"Stop","src_ip":"198.51.100.1","dst_ip":"192.0.2.1","bytes":"10"}
{"vendor":"Cisco","message_id":"305011"}
"#,
        |db, source| {
            let phase = session_coverage(db, &json!({"Session":"end"}))?;
            assert_eq!(
                phase[source.as_str().unwrap()],
                json!({"start":1,"end":4,"unknown":1})
            );
            let t = traffic(
                db,
                &json!({"Mode":"closures","Sensor":[null,"Sophos · B"],"B":{"Session":"end"}}),
            )?;
            assert_eq!(
                t["A"],
                json!({"Events":6,"Measured":2,"Bytes":"18446744073709551620"})
            );
            assert_eq!(t["B"], json!({"Events":4,"Measured":1,"Bytes":"10"}));
            assert_eq!(t["TotalPairs"], 2);
            assert_eq!(t["Pairs"][0]["AEvents"], 2);
            let audit = &t["Audit"][0];
            assert_eq!(audit["Duplicates"], 1);
            assert_eq!(audit["OtherSensors"], 1);
            assert_eq!(audit["NotClosures"], 2);
            assert_eq!(audit["Excluded"][0]["Original"]["Line"], 2);
            assert_eq!(audit["Excluded"][0]["Duplicate"]["Line"], 3);
            let (s, m) = summary_traffic(
                db,
                &json!({"Filter":{"Session":"end"},"Charts":["device_name"]}),
            )?;
            assert_eq!(s["Counts"]["device_name"]["A"], 3);
            assert_eq!(m["Sent"]["Bytes"], "36893488147419103233");
            assert_eq!(m["Received"]["Measured"], 3);
            assert_eq!(m["A"]["Events"], s["Total"]);
            Ok(())
        },
    )
}

#[test]
fn rejects_bad_filters_before_export() -> Result<()> {
    case(r#"{"n":"3"}"#, |db, source| {
        for filter in [
            json!({"PendingRule":"review"}),
            json!({"Blocked":"typo"}),
            json!({"TimeField":"typo"}),
            json!({"Zone":"+14:01"}),
            json!({"From":42,"To":42,"Exclusive":true}),
            json!({"Offsets":[{"Source":source,"From":1,"To":50},{"Source":source,"From":49}]}),
            json!({"Correlation":{"Origin":1,"Line":1,"Source":source}}),
            json!({"Conditions":[{"Field":"n","Op":"between","Values":["3","2"]}]}),
            json!({"Conditions":[{"Field":"n","Op":">","Values":["1e9000000"]}]}),
            json!({"Conditions":[{"Field":"n","Op":"in","Values":[]}]}),
        ] {
            assert!(summary(db, &json!({"Filter":filter})).is_err());
            assert!(selection(db, &filter, &mut |_| panic!("unexpected row")).is_err());
        }
        for q in [
            json!({"Metric":"other"}),
            json!({"Mode":"all"}),
            json!({"Skip":[-1]}),
        ] {
            assert!(traffic(db, &q).is_err());
        }
        Ok(())
    })
}

#[test]
fn pages_have_stable_progress_and_export_has_no_page_limit() -> Result<()> {
    let data=(0..2100).map(|i|json!({"timestamp":1800000000+i,"start":1800000000-i,"action":if i%100==0{"drop"}else{"allow"}}).to_string()).collect::<Vec<_>>().join("\n");
    case(&data, |db, _| {
        let mut positions = Vec::new();
        let mut prefix = Vec::new();
        let q = json!({"Order":"chronological","Filter":{"Equals":{"action":"drop"}}});
        let p = search_progress(db, &q, &mut |pos, rows| {
            positions.push(pos);
            assert!(rows.starts_with(&prefix));
            prefix = rows.to_vec();
            Ok(())
        })?;
        assert_eq!(positions, [1, 1901, 2048]);
        assert_eq!(p["Rows"], Value::Array(prefix));
        let first = search(
            db,
            &json!({"Order":"chronological","Filter":{"TimeField":"start"},"Limit":25}),
        )?;
        assert_eq!(first["More"], true);
        assert_eq!(first["Rows"][0]["ID"], 2100);
        let second = search(
            db,
            &json!({"Order":"chronological","Filter":{"TimeField":"start"},"Limit":25,"After":first["Rows"][24]["ID"]}),
        )?;
        assert_eq!(second["Rows"][0]["ID"], 2075);
        let mut count = 0;
        selection(db, &json!({}), &mut |_| {
            count += 1;
            Ok(())
        })?;
        assert_eq!(count, 2100);
        Ok(())
    })
}

#[test]
fn indexed_bins_match_filtered_scans_across_epoch_and_open_limits() -> Result<()> {
    case(
        r#"{"timestamp":"1969-12-31T23:59:59Z","action":"deny"}
{"timestamp":"1970-01-01T00:00:00Z","action":"deny"}
{"timestamp":"2026-03-01T00:00:03Z","action":"allow"}
{"timestamp":"invalid","action":"deny"}
"#,
        |db, _| {
            for filter in [
                json!({}),
                json!({"From":1}),
                json!({"To":-1}),
                json!({"To":1,"Exclusive":true}),
                json!({"From":1,"To":2}),
            ] {
                let indexed = summary(db, &json!({"Filter":filter}))?;
                let scan = summary(db, &json!({"Filter":filter,"Charts":["action"]}))?;
                for key in ["Total", "Undated", "Start", "Step", "Bins"] {
                    assert_eq!(indexed[key], scan[key], "filter={filter}, key={key}");
                }
            }
            check(db, json!({}), &[1, 2, 3, 4])?;
            Ok(())
        },
    )
}

#[test]
fn projected_pan_fields_are_selected_per_event_type() -> Result<()> {
    case(
        r#"{"vendor":"Palo Alto","type":"TRAFFIC","future_use":"1","field_108":"client-server"}
{"vendor":"Palo Alto","type":"THREAT","future_use":"1","field_108":"2026-01-02T01:02:21.999+01:00"}
"#,
        |db, _| {
            let clock = "2026-01-02T01:02:21.999+01:00";
            check(db, json!({"Equals":{"field_108":clock}}), &[2])?;
            check(db, json!({"Equals":{"high_res_timestamp":clock}}), &[2])?;
            check(
                db,
                json!({"Equals":{"technology_of_app":"client-server"}}),
                &[1],
            )?;
            let s = summary(
                db,
                &json!({"Charts":["field_108","high_res_timestamp","technology_of_app"]}),
            )?;
            assert_eq!(s["Counts"]["field_108"][clock], 1);
            assert_eq!(s["Counts"]["field_108"]["client-server"], 1);
            assert_eq!(s["Counts"]["technology_of_app"]["client-server"], 1);
            assert_eq!(s["Counts"]["high_res_timestamp"][clock], 1);
            Ok(())
        },
    )
}

#[test]
fn legacy_directional_counters_and_duplicate_audit_pagination() -> Result<()> {
    let line = r#"{"vendor":"Sophos","device_name":"A","connevent":"Stop","src_ip":"192.0.2.1","dst_ip":"198.51.100.1","sent_bytes":"128","recv_bytes":"0"}"#;
    case(&vec![line; 53].join("\n"), |db, _| {
        db.execute(
            "DELETE FROM cols WHERE k IN ('fbytes','fbytes_sent','fbytes_received')",
            [],
        )?;
        let t = traffic(
            db,
            &json!({"Mode":"closures","Skip":[50],"A":{"Equals":{"bytes":"128"}}}),
        )?;
        assert_eq!(t["A"], json!({"Events":53,"Measured":1,"Bytes":"128"}));
        assert_eq!(t["Audit"][0]["Duplicates"], 52);
        let excluded = t["Audit"][0]["Excluded"].as_array().unwrap();
        assert_eq!(excluded.len(), 2);
        assert_eq!(excluded[0]["Original"]["ID"], 1);
        assert_eq!(excluded[0]["Duplicate"]["ID"], 52);
        assert_eq!(excluded[1]["Duplicate"]["ID"], 53);
        Ok(())
    })
}
