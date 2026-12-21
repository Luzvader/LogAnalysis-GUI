use super::*;
use crate::query;

pub(super) fn filters(
    view: &mut Value,
    mut edit: impl FnMut(&mut Value) -> Result<()>,
) -> Result<()> {
    ensure!(view.is_object(), "vista no válida");
    edit(&mut view["Filter"])?;
    if let Some(tabs) = view["Tabs"].as_array_mut() {
        for tab in tabs {
            ensure!(tab.is_object(), "pestaña no válida");
            edit(&mut tab["Filter"])?;
        }
    }
    Ok(())
}

pub(super) fn stale(db: &Connection, f: &mut Value) -> Result<bool> {
    let rule = s(&f["Rule"]);
    if !rule.is_empty() && db.query_row("SELECT NOT EXISTS(SELECT 1 FROM runs WHERE rule=? AND upto=(SELECT COALESCE(SUM(n),0) FROM sources))",[rule],|r|r.get::<_,bool>(0))?{
        f["PendingRule"]=f["Rule"].take();
        f["Rule"]=json!("");
        return Ok(true)
    }
    Ok(false)
}

fn valid_tab(tab: &Value) -> Result<()> {
    ensure!(
        tab.is_object()
            && (tab["Order"].is_null() || tab["Order"].is_string())
            && matches!(s(&tab["Order"]), "" | "ingest" | "chronological"),
        "vista no válida"
    );
    for (k, limit) in [("Columns", 4096), ("Charts", 12)] {
        let items = &tab[k];
        ensure!(
            items.is_null()
                || (items.is_array()
                    && arr(items).len() <= limit
                    && arr(items).iter().all(Value::is_string)),
            "lista de campos no válida"
        );
    }
    ensure!(
        tab["Raw"].is_null() || tab["Raw"].is_boolean(),
        "vista no válida"
    );
    query::validate_filter(&tab["Filter"])
}
pub(super) fn encode(v: &mut Value) -> Result<Vec<u8>> {
    valid_tab(v)?;
    ensure!(
        ["ActiveTab", "DefaultOrder"]
            .iter()
            .all(|&k| v[k].is_null() || v[k].is_string()),
        "vista no válida"
    );
    let tabs = arr(&v["Tabs"]);
    ensure!(
        (v["Tabs"].is_null() || v["Tabs"].is_array())
            && tabs.len() <= 32
            && matches!(s(&v["DefaultOrder"]), "" | "ingest" | "chronological"),
        "vista fuera de los límites permitidos"
    );
    ensure!(
        v["Notes"].is_null() || v["Notes"].is_string(),
        "notas no válidas"
    );
    ensure!(
        v["Rules"].is_null()
            || (v["Rules"].is_array()
                && arr(&v["Rules"]).iter().all(|r| r.is_object()
                    && ["Name", "Kind", "Source", "Author"]
                        .iter()
                        .all(|&k| r[k].is_null() || r[k].is_string()))),
        "reglas no válidas"
    );
    let mut ids = BTreeSet::new();
    let mut active = None;
    for tab in tabs {
        let id = s(&tab["ID"]);
        let name = s(&tab["Name"]);
        ensure!(
            !id.is_empty()
                && id.len() <= 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                && ids.insert(id)
                && !name.is_empty()
                && name.trim() == name
                && name.chars().count() <= 60
                && !name.chars().any(char::is_control)
                && matches!(s(&tab["Screen"]), "search" | "board"),
            "pestaña de análisis no válida"
        );
        valid_tab(tab)?;
        if id == s(&v["ActiveTab"]) {
            active = Some(tab.clone());
        }
    }
    if let Some(tab) = active {
        for k in ["Columns", "Charts", "Filter", "Raw", "Order"] {
            v[k] = tab[k].clone();
        }
    } else {
        ensure!(
            tabs.is_empty() && s(&v["ActiveTab"]).is_empty(),
            "pestaña activa no válida"
        );
    }
    let data = serde_json::to_vec(v)?;
    ensure!(data.len() <= 2 << 20, "vista demasiado grande");
    Ok(data)
}
fn normalized(f: &Value) -> Value {
    let mut result = json!({});
    if let Some(obj) = f.as_object() {
        for (k, v) in obj {
            if !(v.is_null()
                || v == ""
                || v == false
                || v == 0
                || v == &json!([])
                || v == &json!({}))
            {
                result[k] = v.clone();
            }
        }
    }
    result
}
fn patch(db: &Connection, view: &mut Value, change: &Value) -> Result<()> {
    ensure!(
        change.is_object() && (change["Equals"].is_null() || change["Equals"].is_object()),
        "cambio de vista inválido"
    );
    const CONFLICT: &str =
        "la vista guardada ha cambiado, vuelve a abrir el caso antes de revisar la propuesta";
    let tab_id = s(&change["TabID"]);
    let target = if arr(&view["Tabs"]).is_empty() {
        ensure!(matches!(tab_id, "" | "principal"), CONFLICT);
        view
    } else {
        view["Tabs"]
            .as_array_mut()
            .context(CONFLICT)?
            .iter_mut()
            .find(|t| t["ID"] == tab_id)
            .context(CONFLICT)?
    };
    for key in ["Columns", "Charts", "Raw"] {
        if !change[key].is_null() {
            ensure!(
                target[key] == change[key]["Before"]
                    || (key == "Raw" && target[key].is_null() && change[key]["Before"] == false),
                CONFLICT
            );
            target[key] = change[key]["After"].clone();
        }
    }
    let f = &mut target["Filter"];
    if f.is_null() {
        *f = json!({});
    }
    if s(&change["Filter"]["Rule"]).is_empty() {
        stale(db, f)?;
    }
    ensure!(
        s(&f["Source"]) == s(&change["Source"])
            && s(&f["Member"]) == s(&change["Member"])
            && (change["Filter"].is_null() || normalized(f) == normalized(&change["Filter"])),
        CONFLICT
    );
    if let Some(edits) = change["Equals"].as_object() {
        ensure!(edits.len() <= 3, "demasiados filtros en el cambio de vista");
        for (k, pair) in edits {
            ensure!(f["Equals"][k] == pair["Before"], CONFLICT);
            if pair["After"].is_null() {
                if let Some(obj) = f["Equals"].as_object_mut() {
                    obj.remove(k);
                }
            } else {
                f["Equals"][k] = pair["After"].clone();
            }
        }
    }
    Ok(())
}

pub fn save(db: &mut Connection, input: &Value) -> Result<Value> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let partial = !input["ViewChange"].is_null();
    let mut view = if partial {
        let bytes: Vec<u8> = tx.query_row("SELECT view FROM info", [], |r| r.get(0))?;
        let mut v = serde_json::from_slice(&bytes)?;
        patch(&tx, &mut v, &input["ViewChange"])?;
        v
    } else {
        input["View"].clone()
    };
    tx.execute("UPDATE info SET view=?", [encode(&mut view)?])?;
    tx.commit()?;
    Ok(if partial { view } else { json!(true) })
}
