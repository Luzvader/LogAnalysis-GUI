//! Optional UCI Internet Firewall Data. See docs/DATASETS.md for provenance.
use anyhow::Result;
use loganalysis::{analysis, db, query};
use serde_json::json;

#[test]
#[ignore = "requiere LOGANALYSIS_UCI con el ZIP público original"]
fn internet_firewall_data() -> Result<()> {
    let mut file = std::fs::File::open(std::env::var("LOGANALYSIS_UCI")?)?;
    let size = file.metadata()?.len();
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let id = db::create(root, "UCI")?;
    let mut db = db::open(root, &id)?;
    let digest = "9865aa2f47a269b4d76c48ea33f30c3a050da855b9ab7a5d218fe560eff9470a";
    let source = db::add(
        &root.join(&id),
        &mut db,
        "uci.zip",
        &mut file,
        Some((digest, size)),
        &mut |_| Ok(()),
    )?;
    assert_eq!(source["Count"], 65532);
    let s = query::summary(
        &db,
        &json!({"Charts":["action","Action","src_port","Source Port","dst_port","Destination Port","bytes","Bytes"]}),
    )?;
    assert_eq!(s["Undated"], 65532);
    assert_eq!(
        s["Counts"]["action"],
        json!({"allow":37640,"deny":14987,"drop":12851,"reset-both":54})
    );
    for (a, b) in [
        ("action", "Action"),
        ("src_port", "Source Port"),
        ("dst_port", "Destination Port"),
        ("bytes", "Bytes"),
    ] {
        assert_eq!(s["Counts"][a], s["Counts"][b]);
    }
    assert_eq!(s["Counts"]["dst_port"]["53"], 15414);
    assert_eq!(s["Counts"]["dst_port"]["445"], 12891);
    assert_eq!(s["Counts"]["dst_port"]["443"], 11684);
    assert_eq!(s["Counts"]["src_port"]["58638"], 840);
    let mut bytes = 0u64;
    let mut total = 0;
    query::selection(&db, &json!({}), &mut |row| {
        bytes += row["Fields"]["bytes"].as_str().unwrap().parse::<u64>()?;
        total += 1;
        Ok(())
    })?;
    assert_eq!((total, bytes), (65532, 6364726697));
    let rules = analysis::library();
    for rule in rules.as_array().unwrap() {
        let expected = match rule["Name"].as_str().unwrap() {
            "Denegaciones de red" => 27838,
            "Sesión de gran volumen" => 8,
            "Puertos de protocolos en texto claro" => 4306,
            _ => 0,
        };
        let count = analysis::handle("run", root, &id, &json!({"Rule":rule}), false)?;
        assert_eq!(count, expected, "{}", rule["Name"]);
        let summary = query::summary(&db, &json!({"Filter":{"Rule":rule["Name"]}}))?;
        assert_eq!(summary["Total"], expected);
    }
    Ok(())
}
