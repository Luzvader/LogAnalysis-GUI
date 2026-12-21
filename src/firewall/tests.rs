use super::*;
use std::io::Write;
use std::path::Path;

fn events(input: &[u8]) -> Result<Vec<Event>> {
    let mut result = Vec::new();
    parse(&mut &input[..], &mut |e| {
        result.push(e);
        Ok(())
    })?;
    Ok(result)
}

#[test]
fn formats() -> Result<()> {
    let fixtures: Vec<(String, String, String, Fields)> =
        serde_json::from_str(include_str!("formats.json"))?;
    assert_eq!(fixtures.len(), 63);
    for (name, input, vendor, want) in fixtures {
        let got = events(format!("{input}\r\n").as_bytes()).with_context(|| name.clone())?;
        assert_eq!(got.len(), 1, "{name}");
        let e = &got[0];
        if !vendor.is_empty() {
            assert_eq!(e.vendor, vendor, "{name}");
        }
        assert_eq!(e.raw, input.rsplit('\n').next().unwrap(), "{name}");
        for (k, v) in want {
            assert_eq!(
                e.fields.get(&k).map_or("", String::as_str),
                v,
                "{name}: {k}"
            );
            if v.is_empty() {
                assert!(!e.fields.contains_key(&k));
            }
        }
    }
    Ok(())
}

#[test]
fn line_numbers_and_verbatim_source() -> Result<()> {
    for (input, raw, line) in [
        (
            "src,dst,user\r\n192.0.2.1,198.51.100.1,\"a\r\nb\"\r\n192.0.2.2,198.51.100.2,c",
            "192.0.2.2,198.51.100.2,c",
            4,
        ),
        (
            "\n[\n{\"src\":\"192.0.2.1\",\"info\":\"} \\\"\"},\r\n{\"src\":\"192.0.2.2\"}\n]",
            "{\"src\":\"192.0.2.2\"}",
            4,
        ),
        (
            "{\"src\":\"192.0.2.1\"}\n\n{\"src\":\"192.0.2.2\"}",
            "{\"src\":\"192.0.2.2\"}",
            3,
        ),
        (
            "{\n\"logs-count\":2,\n\"logs\":[{\"src\":\"192.0.2.1\"},\r\n{\"src\":\"192.0.2.2\"}],\n\"id\":9}",
            "{\"src\":\"192.0.2.2\"}",
            4,
        ),
        (
            "{\n\"src\":\"192.0.2.1\"\n}\n{\n\"src\":\"192.0.2.2\"\n}",
            "{\n\"src\":\"192.0.2.2\"\n}",
            4,
        ),
        (
            "<?xml version=\"1.0\"?>\n<response><log><logs><entry><src>192.0.2.1</src></entry>\n<entry logid=\"8\"><src>192.0.2.2</src></entry></logs></log></response>",
            "<entry logid=\"8\"><src>192.0.2.2</src></entry>",
            3,
        ),
    ] {
        let got = events(input.as_bytes())?;
        assert_eq!(got.len(), 2, "{input}");
        assert_eq!(got[1].line, line);
        assert_eq!(got[1].raw, raw);
        assert_eq!(got[1].fields["src_ip"], "192.0.2.2");
    }
    Ok(())
}

#[test]
fn pan_columns_and_time() -> Result<()> {
    for (kind, len, clock, known) in [
        (
            "TRAFFIC",
            131,
            103,
            &[
                (39, "future_use_39"),
                (55, "src_uuid"),
                (66, "rule_uuid"),
                (96, "src_edl"),
                (102, "session_owner"),
                (108, "technology_of_app"),
                (120, "k8s_cluster_id"),
                (131, "tos"),
            ][..],
        ),
        (
            "THREAT",
            123,
            108,
            &[
                (41, "future_use_41"),
                (55, "dg_hier_level_1"),
                (64, "http_method"),
                (75, "http_headers"),
                (77, "rule_uuid"),
                (100, "src_edl"),
                (101, "dst_edl"),
                (102, "hostid"),
                (103, "serialnumber"),
                (104, "domain_edl"),
                (105, "src_dag"),
                (106, "dst_dag"),
                (107, "partial_hash"),
                (109, "reason"),
                (110, "justification"),
                (122, "flow_type"),
                (123, "cluster_name"),
            ][..],
        ),
        (
            "URL",
            125,
            110,
            &[
                (75, "request_headers"),
                (76, "response_headers"),
                (77, "http_status_code"),
                (125, "flow_type"),
            ][..],
        ),
        ("URLFILTERING", 125, 110, &[(78, "url_category_list")][..]),
        ("SYSTEM", 26, 26, &[(23, "device_name")][..]),
        ("CONFIG", 28, 28, &[(26, "comment")][..]),
        (
            "AUTHENTICATION",
            47,
            34,
            &[(33, "rule_uuid"), (45, "user_agent")][..],
        ),
        ("AUTH", 47, 34, &[(46, "sessionid")][..]),
        ("USERID", 37, 34, &[(33, "tag_name")][..]),
        ("HIPMATCH", 32, 31, &[(27, "srcipv6")][..]),
        ("GLOBALPROTECT", 50, 37, &[(42, "gateway")][..]),
        (
            "DECRYPTION",
            107,
            73,
            &[
                (6, "config_version"),
                (22, "time_received"),
                (40, "tls_version"),
                (64, "sni"),
                (107, "cluster_name"),
            ][..],
        ),
    ] {
        let mut cells: Vec<_> = (1..=len + 1).map(|pos| format!("v{pos}")).collect();
        cells[0] = "1".into();
        cells[1] = "2026/01/02 01:02:21".into();
        cells[2] = "0123".into();
        cells[3] = kind.into();
        cells[4] = "end".into();
        cells[6] = "2026/01/02 01:02:03.1234".into();
        cells[clock - 1] = "2026-01-02T01:02:21.999+01:00".into();
        let data = cells.join(",");
        let got = events(data.as_bytes())?;
        let e = &got[0];
        assert_eq!(e.raw, data);
        assert_eq!(e.vendor, "Palo Alto");
        assert_eq!(e.fields["timestamp"], "2026-01-02T00:02:03.1234Z", "{kind}");
        assert_eq!(e.fields["high_res_timestamp"], cells[clock - 1]);
        let columns = pan::columns(kind).unwrap();
        assert_eq!(columns.len(), len);
        for &(pos, k) in known {
            assert_eq!(e.fields[k], cells[pos - 1]);
        }
        for (i, key) in columns.iter().enumerate() {
            assert_eq!(e.fields[key], cells[i]);
            assert!(!e.fields.contains_key(&format!("field_{}", i + 1)));
        }
        assert_eq!(e.fields[&format!("field_{}", len + 1)], cells[len]);
        assert_eq!(
            pan_aliases()[kind][&format!("field_{clock}")],
            "high_res_timestamp"
        );
    }
    Ok(())
}

#[test]
fn utf16_strict() -> Result<()> {
    for order in [u16::to_le_bytes, u16::to_be_bytes] {
        let buf: Vec<_> = "\u{feff}src,dst,text\r\n192.0.2.1,203.0.113.1,🧪á𝄞\r\n"
            .encode_utf16()
            .flat_map(order)
            .collect();
        assert_eq!(events(&buf)?[0].fields["text"], "🧪á𝄞");
    }
    for bad in [&b"\xff\xfeX"[..], &b"\xfe\xff\xd8\x00"[..], b"\xff", b"x\0"] {
        assert!(events(bad).is_err());
    }
    Ok(())
}

#[test]
fn invalid_inputs_and_cancellation() {
    for input in [
        "src,dst\n\"unfinished",
        "[{},]",
        "[{",
        "<row>",
        "{\"bad\"",
        "CEF:0|bad",
        &"X".repeat(MAX_SIZE + 1),
        &" a=1".repeat(MAX_FIELDS + 1),
    ] {
        assert!(
            events(input.as_bytes()).is_err(),
            "accepted malformed input"
        );
    }
    for mut input in [
        &b"src=a\nsrc=b"[..],
        b"[{},{}]",
        b"<root><row/><row/></root>",
    ] {
        let mut calls = 0;
        assert!(
            parse(&mut input, &mut |_e| {
                calls += 1;
                bail!("stop")
            })
            .is_err()
        );
        assert_eq!(calls, 1);
    }
}

#[test]
fn archive_members_and_truncation() -> Result<()> {
    for name in [
        "overlap.zip",
        "overlap.7z",
        "overlap-rar4.rar",
        "overlap-rar5.rar",
    ] {
        let path = Path::new("internal/cases/testdata/archive").join(name);
        let mut members = HashMap::new();
        read(&path, name, &mut |member, _| {
            *members.entry(member.to_owned()).or_insert(0) += 1;
            Ok(())
        })
        .with_context(|| name)?;
        assert_eq!(members.len(), 3);
        assert_eq!(members.values().sum::<i32>(), 213);
        let bytes = std::fs::read(path)?;
        let mut truncated = tempfile::NamedTempFile::new()?;
        truncated.write_all(&bytes[..bytes.len() - 100])?;
        assert!(
            read(truncated.path(), name, &mut |_, _| Ok(())).is_err(),
            "accepted truncated {name}"
        );
    }
    Ok(())
}

#[test]
fn fortigate_native_and_csv() -> Result<()> {
    for (name, expected) in [
        (
            "fortios.txt",
            r#"[[1,{"subtype":"forward","timestamp":"2026-02-13T09:35:06+05:30","eventtime":"1770955506123456789","action":"close","protocol":"tcp","src_ip":"192.0.2.10","dst_ip":"198.51.100.10","src_port":"51000","dst_port":"443","transip":"203.0.113.10","transport":"61000","rule":"Lab web","bytes":"400"},[]],[2,{"timestamp":"2026-02-12T23:05:07-05:00","action":"deny","protocol":"icmpv6","src_ip":"2001:db8:1::10","dst_ip":"2001:db8:2::10","bytes":"0"},["src_port","dst_port"]],[3,{"subtype":"system","action":"login","user":"lab-admin","status":"success","timestamp":"2026-02-13T04:05:08+00:00"},["protocol","dst_port"]],[4,{"subtype":"vpn","action":"tunnel-up","remip":"192.0.2.30","timestamp":"2026-02-13T04:05:09Z"},["src_ip","dst_ip"]],[5,{"subtype":"dns","timestamp":"2026-02-13T04:05:10.123456789Z","qtype":"AAAA","query":"resolver.example.","protocol":"udp","dst_port":"53"},["action","url"]],[6,{"subtype":"webfilter","action":"blocked","method":"GET","user_agent":"Lab Browser/1.0","url":"https://web.example/report?view=summary","msg":"Lab policy blocked \"reports\""},["query"]],[7,{"FTNTFGTsubtype":"ips","timestamp":"2026-02-13T04:05:12Z","action":"reset","protocol":"tcp","src_ip":"192.0.2.70","dst_port":"443","rule":"9"},[]],[8,{"subtype":"app-ctrl","app":"Lab Client","appcat":"Web.Client","action":"pass","hostname":"client.example"},["query"]]]"#,
        ),
        (
            "fortios.csv",
            r#"[[2,{"timestamp":"2026-02-13T09:35:06+05:30","action":"close","action.2":"reviewed","url":"https://web.example/?a=1,b=2","msg":"Closed, with note"},[]],[3,{"date":"2026-02-13","time":"","timestamp":"2026-02-13T04:05:07.123456789Z","src_ip":"2001:db8:1::10","action":"deny","protocol":"icmpv6"},["dst_port"]],[4,{"date":"","time":"04:05:10","timestamp":"2026-02-13T04:05:10Z","action":"","query":"resolver.example.","protocol":"udp"},[]],[5,{"timestamp":"2026-02-13T04:05:11+00:00","method":"GET","msg":"Line A\nLine \"B\""},["query"]],[7,{"timestamp":"2026-02-13","action":"tunnel-up"},["src_ip","dst_ip"]],[8,{"subtype":"system","action":"login","src_ip":"192.0.2.20"},["timestamp","dst_port"]]]"#,
        ),
    ] {
        let path = Path::new("internal/firewall/testdata/fortigate").join(name);
        let rows = events(&std::fs::read(path)?)?;
        let expected: Vec<(i64, Fields, Vec<String>)> = serde_json::from_str(expected)?;
        assert_eq!(rows.len(), expected.len());
        for (row, (line, want, absent)) in rows.into_iter().zip(expected) {
            assert_eq!(row.line, line);
            assert_eq!(row.vendor, "Fortinet");
            for (k, v) in want {
                assert_eq!(row.fields.get(&k), Some(&v), "{name}:{line}: {k}");
            }
            for k in absent {
                assert!(
                    !row.fields.contains_key(&k),
                    "{name}:{line}: unexpected {k}"
                );
            }
        }
    }
    Ok(())
}

fn workbook(rows: &str, link: &str) -> Result<tempfile::NamedTempFile> {
    let file = tempfile::NamedTempFile::new()?;
    let mut zip = zip::ZipWriter::new(file);
    for (name, data) in [
        (
            "xl/workbook.xml",
            r#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet sheetId="1" name="FW 1" r:id="rId3"/><sheet sheetId="2" name="FW 2" state="hidden" r:id="rId2"/></sheets></workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            &format!(
                r#"<Relationships><Relationship Id="rId2" Target="/xl/worksheets/sheet1.xml"/><Relationship Id="rId3" {link}/></Relationships>"#
            ),
        ),
        (
            "xl/sharedStrings.xml",
            r#"<sst><si><t>source</t></si><si><r><t>ac</t></r><r><t>tion</t></r></si></sst>"#,
        ),
        (
            "xl/worksheets/sheet2.xml",
            &format!("<worksheet><sheetData>{rows}</sheetData></worksheet>"),
        ),
        (
            "xl/worksheets/sheet1.xml",
            r#"<worksheet><sheetData><row><c t="inlineStr"><is><r><t>E&amp;</t></r><r><t>W</t></r></is></c><c t="b"><v>1</v></c></row></sheetData></worksheet>"#,
        ),
    ] {
        zip.start_file(name, zip::write::SimpleFileOptions::default())?;
        zip.write_all(data.as_bytes())?;
    }
    Ok(zip.finish()?)
}

#[test]
fn workbook_sheets_order_sparse_cells_and_rejections() -> Result<()> {
    let valid = r#"Target="worksheets/sheet2.xml""#;
    let rows = r#"<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>
        <row r="3"><c r="A3" t="inlineStr"><is><t>192.0.2.1</t></is></c><c r="B3"><f>42+1</f><v>43</v></c><c t="str"><v>deny,"log"</v></c></row>"#;
    let file = workbook(rows, valid)?;
    let mut got = Vec::new();
    read(file.path(), "firewall.xlsx", &mut |name, event| {
        got.push((name.to_owned(), event));
        Ok(())
    })?;
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].0, "FW 1");
    assert_eq!(got[0].1.line, 3);
    assert_eq!(got[0].1.raw, "192.0.2.1,43,\"deny,\"\"log\"\"\"");
    assert_eq!(got[0].1.fields["src_ip"], "192.0.2.1");
    assert_eq!(got[0].1.fields["field_2"], "43");
    assert_eq!(got[0].1.fields["action"], "deny,\"log\"");
    assert_eq!(got[1].0, "FW 2");
    assert_eq!(got[1].1.raw, "E&W,1");
    assert!(read(file.path(), "firewall.xlsx", &mut |_, _| bail!("stop")).is_err());
    for bad in [
        r#"<c/>"#,
        r#"<row><c t="s"/></row>"#,
        r#"<row><c><f>42+1</f><v/></c></row>"#,
        r#"<row><c t="s"><v>3</v></c></row>"#,
        r#"<row><c r="XFD1"/></row>"#,
        r#"<row><c r="B1"/><c r="B1"/></row>"#,
        r#"<row><c r="A2"/></row>"#,
        r#"<row r="7"/><row r="6"/>"#,
        r#"<row><c><f>42+1</f></c></row>"#,
        "<row>",
        &format!("{}{}", "<t>".repeat(70), "</t>".repeat(70)),
        &format!("<row><c><v>{}</v></c></row>", "a".repeat(2 << 20)),
    ] {
        assert!(read(workbook(bad, valid)?.path(), "bad.xlsx", &mut |_, _| Ok(())).is_err());
    }
    for bad in [
        r#"TargetMode="External" Target="worksheets/sheet2.xml""#,
        r#"Target="worksheets/../sheet2.xml""#,
        r#"Target="worksheets/sheet1.xml""#,
    ] {
        assert!(read(workbook(rows, bad)?.path(), "bad.xlsx", &mut |_, _| Ok(())).is_err());
    }
    Ok(())
}

#[test]
fn short_reads_and_multiple_gzip_segments() -> Result<()> {
    struct Single<'a>(&'a [u8]);
    impl Read for Single<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(&mut buf[..1])
        }
    }
    let mut one =
        Single(b"\xef\xbb\xbf<root>\n<row><field name=\"src\">192.0.2.1</field></row></root>");
    let mut got = Vec::new();
    parse(&mut one, &mut |e| {
        got.push(e);
        Ok(())
    })?;
    assert_eq!(got[0].fields["src_ip"], "192.0.2.1");
    assert_eq!(
        got[0].raw,
        "<row><field name=\"src\">192.0.2.1</field></row>"
    );
    let mut file = tempfile::NamedTempFile::new()?;
    for text in ["src,action\n192.0.2.1,deny\n", "192.0.2.2,allow\n"] {
        let mut gz = flate2::write::GzEncoder::new(&mut file, flate2::Compression::default());
        gz.write_all(text.as_bytes())?;
        gz.finish()?;
    }
    let mut rows = Vec::new();
    read(file.path(), "logs.csv.gz", &mut |name, e| {
        assert!(name.is_empty());
        rows.push(e);
        Ok(())
    })?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].fields["action"], "allow");
    file.as_file()
        .set_len(file.as_file().metadata()?.len() - 1)?;
    assert!(read(file.path(), "truncated.gz", &mut |_, _| Ok(())).is_err());
    Ok(())
}
