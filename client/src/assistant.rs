//! Browser-side assistant. Proposal edits operate only on the captured selection.
use crate::{escape, from_js, to_js};
use serde_json::{Value, json};
use std::fmt::Write;
use wasm_bindgen::prelude::*;

type JsResult<T> = Result<T, JsValue>;
fn error(s: &str) -> JsValue {
    js_sys::Error::new(s).into()
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn html(v: &Value) -> String {
    escape(text(v))
}
fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}
fn entries(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flatten()
}
fn joined(v: &Value) -> String {
    list(v).iter().map(text).collect::<Vec<_>>().join(", ")
}
fn count(v: &Value) -> u64 {
    v.as_u64().unwrap_or_default()
}
fn number(n: u64) -> String {
    let mut digits = n.to_string();
    if digits.len() >= 5 {
        let mut i = digits.len() - 3;
        while i > 0 {
            digits.insert(i, '.');
            i = i.saturating_sub(3);
        }
    }
    digits
}
fn num(v: &Value) -> String {
    number(count(v))
}

fn exact(filters: &Value, added: &Value) -> Result<Value, &'static str> {
    let mut next = if filters.is_object() {
        filters.clone()
    } else {
        json!({})
    };
    for (field, value) in entries(added) {
        next[field] = value.clone()
    }
    if entries(&next).count() > 64 {
        return Err("La vista supera el máximo de 64 filtros exactos.");
    }
    Ok(next)
}

#[wasm_bindgen]
pub fn quick_apply(filters: &JsValue, added: &JsValue) -> JsResult<JsValue> {
    let merged = exact(&from_js(filters)?, &from_js(added)?)
        .map_err(|_| error("Quita algún filtro antes de aplicar esta propuesta."))?;
    to_js(&merged)
}

fn plan(suggestion: &Value, before: &Value, fields: &Value) -> Result<Value, &'static str> {
    let valid = |f: &Value| f.is_string() && list(fields).contains(f);
    let mut after = before.clone();
    let mut nonempty = false;
    for (key, prop, limit) in [("columns", "Columns", 12), ("charts", "Charts", 4)] {
        let items = &suggestion[key];
        if items.is_null() {
            continue;
        }
        if !items.is_array() || list(items).len() > limit || !list(items).iter().all(valid) {
            return Err("La vista propuesta contiene campos o filtros inválidos.");
        }
        let mut unique = vec![];
        for item in list(items) {
            if !unique.contains(item) {
                unique.push(item.clone())
            }
        }
        if !unique.is_empty() {
            nonempty = true;
            after[prop] = Value::Array(unique);
            if prop == "Columns" {
                after["Raw"] = json!(false)
            }
        }
    }
    let filters = &suggestion["filters"];
    if (!filters.is_object() && !filters.is_null())
        || entries(filters).count() > 3
        || (!nonempty && entries(filters).next().is_none())
        || entries(filters).any(|(k, v)| !list(fields).iter().any(|f| f == k) || text(v).is_empty())
    {
        return Err("La vista propuesta está vacía o contiene filtros inválidos.");
    }
    after["Filter"]["Equals"] = exact(&before["Filter"]["Equals"], filters)?;
    let mut changes = vec![];
    for prop in ["Columns", "Charts", "Raw"] {
        if before[prop] != after[prop] {
            changes.push(json!({"prop":prop,"before":before[prop],"after":after[prop]}))
        }
    }
    for (field, value) in entries(&after["Filter"]["Equals"]) {
        let prior = &before["Filter"]["Equals"][field];
        if prior != value {
            changes.push(json!({"prop":"Equals","key":field,"before":prior,"after":value}))
        }
    }
    let charts = if !list(&after["Charts"]).is_empty() {
        after["Charts"].clone()
    } else if !list(&after["Columns"]).is_empty() {
        Value::Array(list(&after["Columns"]).iter().take(4).cloned().collect())
    } else {
        Value::Array(
            entries(&after["Filter"]["Equals"])
                .take(4)
                .map(|(k, _)| json!(k))
                .collect(),
        )
    };
    Ok(json!({"query":{"Filter":after["Filter"],"Charts":charts},"after":after,"changes":changes}))
}

#[wasm_bindgen]
pub fn proposal(suggestion: &JsValue, before: &JsValue, fields: &JsValue) -> JsResult<JsValue> {
    let plan = plan(&from_js(suggestion)?, &from_js(before)?, &from_js(fields)?).map_err(error)?;
    to_js(&plan)
}

fn tab<'a>(view: &'a Value, id: &str) -> &'a Value {
    list(&view["Tabs"])
        .iter()
        .find(|t| t["ID"] == id)
        .unwrap_or(view)
}

fn read<'a>(view: &'a Value, change: &Value) -> &'a Value {
    match text(&change["prop"]) {
        "Equals" => &view["Filter"]["Equals"][text(&change["key"])],
        key => &view[key],
    }
}

fn patch(
    id: &str,
    current: &Value,
    baseline: &Value,
    changes: &Value,
    undo: bool,
) -> Result<Value, &'static str> {
    let filter = &current["Filter"];
    let mut out = json!({"TabID":id,"Source":text(&filter["Source"]),"Member":text(&filter["Member"]),"Filter":if undo{&Value::Null}else{filter},"Equals":{}});
    let prior = tab(baseline, id);
    for change in list(changes) {
        if undo && read(current, change) != &change["after"] {
            return Err(
                "La vista se ha editado después de aplicarla. Se han conservado esos cambios.",
            );
        }
        let pair =
            json!({"Before":read(prior,change),"After":change[if undo{"before"}else{"after"}]});
        let prop = text(&change["prop"]);
        if prop == "Equals" {
            out["Equals"][text(&change["key"])] = pair
        } else {
            out[prop] = pair
        }
    }
    Ok(out)
}

#[wasm_bindgen]
pub fn proposal_patch(
    id: &str,
    current: &JsValue,
    baseline: &JsValue,
    changes: &JsValue,
    undo: bool,
) -> JsResult<JsValue> {
    let result = patch(
        id,
        &from_js(current)?,
        &from_js(baseline)?,
        &from_js(changes)?,
        undo,
    )
    .map_err(error)?;
    to_js(&result)
}

// Preserve local edits made during the request and all fields changed by another tab.
fn merge(
    id: &str,
    current: &Value,
    initial: &Value,
    baseline: &Value,
    saved: &Value,
    same_filter: bool,
) -> Value {
    let mut update = json!({"view":{},"filter":{}});
    let old = tab(baseline, id);
    let new = tab(saved, id);
    for key in ["Columns", "Charts", "Raw", "Notes", "Rules"] {
        let (a, b) = if matches!(key, "Notes" | "Rules") {
            (baseline, saved)
        } else {
            (old, new)
        };
        if a[key] != b[key] && current[key] == initial[key] {
            update["view"][key] = b[key].clone()
        }
    }
    let (active, start) = (&current["Filter"], &initial["Filter"]);
    if !same_filter
        || ["Source", "Member"]
            .iter()
            .any(|k| text(&active[*k]) != text(&start[*k]))
    {
        return update;
    }
    let old = &old["Filter"];
    let new = &new["Filter"];
    let mut scope = json!({"Member":""});
    for (field, value) in entries(new) {
        if field != "Equals" {
            scope[field] = value.clone()
        }
    }
    for (field, value) in entries(&scope) {
        if &old[field] != value && active[field] == start[field] {
            update["filter"][field] = value.clone()
        }
    }
    let mut equals = active["Equals"].as_object().cloned().unwrap_or_default();
    for (k, _) in entries(&old["Equals"]).chain(entries(&new["Equals"])) {
        let next = &new["Equals"][k];
        if *next == old["Equals"][k] || active["Equals"][k] != start["Equals"][k] {
            continue;
        }
        if next.is_null() {
            equals.remove(k);
        } else {
            equals.insert(k.clone(), next.clone());
        }
    }
    if active["Equals"].as_object() != Some(&equals) {
        update["filter"]["Equals"] = Value::Object(equals)
    }
    update
}

#[wasm_bindgen]
pub fn proposal_merge(
    id: &str,
    current: &JsValue,
    initial: &JsValue,
    baseline: &JsValue,
    saved: &JsValue,
    same_filter: bool,
) -> JsResult<JsValue> {
    to_js(&merge(
        id,
        &from_js(current)?,
        &from_js(initial)?,
        &from_js(baseline)?,
        &from_js(saved)?,
        same_filter,
    ))
}

#[wasm_bindgen]
pub fn proposal_scope(
    name: &str,
    tab: &str,
    sources: &JsValue,
    filter: &JsValue,
) -> JsResult<String> {
    let sources = from_js(sources)?;
    let f = from_js(filter)?;
    let source = list(&sources)
        .iter()
        .find(|s| s["ID"] == f["Source"])
        .map(|s| text(&s["Name"]))
        .filter(|n| !n.is_empty())
        .or_else(|| f["Source"].as_str().filter(|n| !n.is_empty()))
        .unwrap_or("Todas las fuentes");
    Ok([name, tab, source, text(&f["Member"])]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · "))
}

#[wasm_bindgen]
pub fn proposal_filters(
    filter: &JsValue,
    session: &str,
    time: &str,
    advanced: &JsValue,
) -> JsResult<String> {
    let f = from_js(filter)?;
    let mut result = vec![];
    for (prop, label) in [("Text", "Texto"), ("Rule", "Regla")] {
        if !text(&f[prop]).is_empty() {
            result.push(format!("{label} · {}", text(&f[prop])))
        }
    }
    if !text(&f["Category"]).is_empty() {
        result.push(format!("Relevantes · {}", text(&f["Category"])))
    } else if f["Marked"] == true {
        result.push("Relevantes".to_string())
    }
    if !session.is_empty() {
        result.push(format!("Sesión · {session}"))
    }
    if !time.is_empty() {
        result.push(time.to_owned())
    }
    result.extend(list(&from_js(advanced)?).iter().map(|s| text(s).to_owned()));
    result.extend(entries(&f["Equals"]).map(|(k, v)| format!("{k} = {}", text(v))));
    Ok(if result.is_empty() {
        "Sin filtros adicionales".into()
    } else {
        result.join(" · ")
    })
}

#[wasm_bindgen]
pub fn ai_defaults(admin: &str, model: &str) -> JsResult<JsValue> {
    let saved = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item("ai-settings").ok().flatten())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_default();
    let endpoint = if !admin.is_empty() {
        admin
    } else {
        saved["endpoint"]
            .as_str()
            .filter(|v| !v.is_empty())
            .unwrap_or("http://127.0.0.1:11434/v1/chat/completions")
    };
    let model = saved["model"]
        .as_str()
        .filter(|v| !v.is_empty())
        .unwrap_or(model);
    to_js(&json!({"endpoint":endpoint,"model":model}))
}

#[wasm_bindgen]
pub fn local_ai_address(endpoint: &str) -> bool {
    let Ok(url) = web_sys::Url::new(endpoint) else {
        return false;
    };
    let hostname = url.hostname();
    let host = hostname.trim_matches(['[', ']']);
    matches!(url.protocol().as_str(), "http:" | "https:")
        && url.username().is_empty()
        && url.password().is_empty()
        && url.search().is_empty()
        && url.hash().is_empty()
        && url.pathname().ends_with("/chat/completions")
        && (host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_loopback()))
}

#[wasm_bindgen]
pub fn model_status(detected: &JsValue, model: &str) -> JsResult<JsValue> {
    let items = from_js(detected)?;
    let models = list(&items);
    let item = models.iter().find(|entry| entry["id"] == model);
    let status = match item {
        _ if model.is_empty() => "",
        None => " · El modelo indicado no figura en el catálogo",
        Some(m) if m["loaded"] == true => " · Seleccionado en memoria",
        Some(m) if m["load_known"] == true => " · Seleccionado sin cargar",
        Some(_) => " · Carga en memoria desconocida",
    };
    to_js(
        &json!({"id":item.map(|m|text(&m["id"])).unwrap_or_default(),"message":format!("Proveedor disponible · {} modelos detectados{status}",number(models.len() as u64))}),
    )
}

#[wasm_bindgen]
pub fn ai_review(endpoint: &str, result: &JsValue) -> JsResult<String> {
    let res = from_js(result)?;
    let mode = if res["rtk"] == true {
        "RTK"
    } else {
        "Compactación local"
    };
    Ok(format!(
        r#"<p class="break">Destino · {}</p><small>{} bytes · {mode} · Ahorro de {} bytes frente a JSON</small><pre>{}</pre><button class="primary" id="send">Confirmar y enviar al modelo</button>"#,
        escape(endpoint),
        num(&res["bytes"]),
        num(&res["saved"]),
        html(&res["preview"])
    ))
}

#[wasm_bindgen]
pub fn ai_metrics(input: f64, output: f64) -> String {
    if input > 0. || output > 0. {
        format!(
            "{} tokens de entrada · {} de salida",
            number(input as u64),
            number(output as u64)
        )
    } else {
        "Consumo no informado por el proveedor".into()
    }
}

#[wasm_bindgen]
pub fn proposal_card(
    view: &JsValue,
    index: usize,
    undo_tab: Option<String>,
    active: &str,
) -> JsResult<String> {
    let v = from_js(view)?;
    let mut details = String::new();
    if !list(&v["columns"]).is_empty() {
        let _ = write!(
            details,
            "<p>Columnas · {}</p>",
            escape(&joined(&v["columns"]))
        );
    }
    for (field, value) in entries(&v["filters"]) {
        let _ = write!(
            details,
            "<p>Filtro · {} = {}</p>",
            escape(field),
            html(value)
        );
    }
    if !list(&v["charts"]).is_empty() {
        let _ = write!(
            details,
            "<p>Gráficos de frecuencia · {}</p>",
            escape(&joined(&v["charts"]))
        );
    }
    let undo = undo_tab
        .map(|tab| {
            format!(
                r#"<button data-undo-tab="{}" {}>Deshacer vista propuesta</button>"#,
                escape(&tab),
                if tab == active { "" } else { "disabled" }
            )
        })
        .unwrap_or_default();
    let raw = escape(&serde_json::to_string_pretty(&v).unwrap_or_default());
    Ok(format!(
        r#"<div class="break"><b>Vista propuesta</b>{details}</div>
          <details><summary>Ver JSON</summary><pre>{raw}</pre></details>
          <small class="panel-state" role="status"></small>
          <div class="actions proposal-controls"><button class="primary" data-panel="{index}"></button><button>Aplicar vista propuesta</button>{undo}</div>"#
    ))
}

#[wasm_bindgen]
pub fn review_diff(
    before: &JsValue,
    after: &JsValue,
    old_filter: &str,
    new_filter: &str,
) -> JsResult<String> {
    let a = from_js(before)?;
    let b = from_js(after)?;
    let mut html = String::new();
    let mode = |v: &Value| {
        if v["Raw"] == true {
            "Raw".to_owned()
        } else {
            "Tabla".to_owned()
        }
    };
    let label = |v: &str| {
        if v.is_empty() {
            "Ninguno".to_string()
        } else {
            escape(v)
        }
    };
    for (key, old, new) in [
        ("Filtros", old_filter.to_owned(), new_filter.to_owned()),
        ("Columnas", joined(&a["Columns"]), joined(&b["Columns"])),
        ("Gráficos", joined(&a["Charts"]), joined(&b["Charts"])),
        ("Vista de registros", mode(&a), mode(&b)),
    ] {
        let line = if old == new {
            format!("{} · Sin cambios", label(&old))
        } else {
            format!("Antes · {}<br>Después · {}", label(&old), label(&new))
        };
        let _ = write!(
            html,
            r#"<div class="break"><strong>{key}</strong><br>{line}</div>"#
        );
    }
    Ok(html)
}

#[wasm_bindgen]
pub fn review_counts(old: f64, next: f64, changed: bool) -> JsResult<String> {
    if [old, next]
        .iter()
        .any(|n| !(0.0..=9_007_199_254_740_991.).contains(n) || n.fract() != 0.)
    {
        return Err(error("Recuento local inválido."));
    }
    let empty = if next == 0. {
        " · La selección propuesta está vacía."
    } else {
        ""
    };
    let same = if changed {
        ""
    } else {
        " · La vista ya coincide con la propuesta."
    };
    Ok(format!(
        "Eventos antes · {} · Después · {}{empty}{same}",
        number(old as u64),
        number(next as u64)
    ))
}

#[wasm_bindgen]
pub fn explanation_values(query: &JsValue, summary: &JsValue) -> JsResult<JsValue> {
    let query = from_js(query)?;
    let summary = from_js(summary)?;
    let equals = &query["Filter"]["Equals"];
    let mut filters = vec![];
    let mut html = String::new();
    for field in list(&query["Charts"]) {
        let key = text(field);
        let mut values = entries(&summary["Counts"][key]).collect::<Vec<_>>();
        values.sort_by_key(|(_, n)| std::cmp::Reverse(count(n)));
        let limit = if equals.get(key).is_none() && entries(equals).count() >= 64 {
            r#"disabled title="Límite de filtros alcanzado""#
        } else {
            ""
        };
        let _ = write!(
            html,
            r#"<article class="panel stack"><h4 class="break">{}</h4>"#,
            escape(key)
        );
        if values.is_empty() {
            html.push_str(if summary["Limited"][key] == true {
                "<p>Distribución omitida. Demasiados valores o textos largos.</p>"
            } else {
                "<p>Sin valores.</p>"
            });
        }
        for (value, n) in values {
            let i = filters.len();
            filters.push(json!([field, value]));
            let value = escape(value);
            let n = num(n);
            let _ = write!(
                html,
                r#"<button type="button" class="row explain-value" data-explain-filter="{i}" aria-label="Abrir en Explorador: {} = {value}, {n} eventos" {limit}><span class="break">{value}</span><b>{n}</b></button>"#,
                escape(key)
            );
        }
        html.push_str("</article>");
    }
    to_js(&json!({"filters":filters,"distributions":html}))
}

fn quick_review(r: &Value, processed: u64) -> String {
    let mut reasons = String::new();
    for (field, message) in [
        ("Invalid", "estructura o campo no permitido"),
        ("Absent", "campo ausente en la partición"),
        ("Unobserved", "valor fuera del resumen"),
        ("NoMatch", "sin coincidencias conjuntas"),
        ("Repeated", "repetidas o equivalentes"),
        ("Limited", "límite de 32 candidatas u 8 visibles"),
    ] {
        if count(&r[field]) != 0 {
            let _ = write!(reasons, "<li>{} · {message}</li>", num(&r[field]));
        }
    }
    let causes = if reasons.is_empty() {
        String::new()
    } else {
        format!("<ul>{reasons}</ul>")
    };
    let mut coverage = String::new();
    for (i, key) in ["action", "protocol", "dst_port"].iter().enumerate() {
        let missing = count(&r["Missing"][i]);
        let _ = write!(
            coverage,
            "<li>{key} · {} de {} presentes · {} ausentes · {} valores excluidos por política</li>",
            number(processed.saturating_sub(missing)),
            number(processed),
            number(missing),
            num(&r["Excluded"][i])
        );
    }
    let extra = if r["LocalPeak"] == true {
        " Se añade un filtro local por el máximo de bytes de un registro."
    } else {
        ""
    };
    let discarded = count(&r["Proposed"]).saturating_sub(count(&r["Shown"]));
    format!(
        r#"<details class="quick-review"><summary>Propuestas del modelo · {} recibidas · {} visibles · {} descartadas</summary>
    <p>{} respuestas sin propuestas.{extra}</p>{causes}
    <strong>Cobertura de campos normalizados en el caso</strong><ul>{coverage}</ul>
    <p>Un campo ausente puede faltar en el original o no haberse reconocido. El resumen incluye hasta 48 valores por campo y 8 combinaciones por partición.</p></details>"#,
        num(&r["Proposed"]),
        num(&r["Shown"]),
        number(discarded),
        num(&r["Empty"])
    )
}

#[wasm_bindgen]
pub fn quick_panel(state: &JsValue, last: &str) -> JsResult<String> {
    let s = from_js(state)?;
    let suggestions = list(&s["Suggestions"]);
    let phase = text(&s["Phase"]);
    let mut status = match phase {
        "running" => "Análisis IA en progreso".into(),
        "failed" => format!("Análisis IA interrumpido. {}", text(&s["Error"])),
        "ready" if !suggestions.is_empty() => "Aplica una propuesta a esta vista.".into(),
        "ready" => "No hay propuestas con coincidencias verificadas.".into(),
        "idle" => "El análisis comenzará al añadir eventos al caso.".into(),
        _ => "Puedes activar el análisis automático para este caso.".into(),
    };
    if count(&s["Partitions"]) > 0 {
        let _ = write!(
            status,
            " · {} de {} eventos procesados · {} de {} particiones respondidas",
            num(&s["Processed"]),
            num(&s["Total"]),
            num(&s["Sent"]),
            num(&s["Partitions"])
        );
    }
    let progress = match phase {
        "running" => format!(" · {}/{}", num(&s["Sent"]), num(&s["Partitions"])),
        "failed" => " · Interrumpido".into(),
        _ => String::new(),
    };
    let consent = if s["Consent"] == true {
        r#"<button data-qf="off" class="quiet">Desactivar análisis automático</button>"#
    } else {
        r#"<button data-qf="on">Activar análisis automático</button>"#
    };
    let mut panel = format!(
        r#"<summary>Filtros rápidos de IA · Todo el caso{progress}</summary>
      <div class="stack"><div class="row"><small class="break">{}{}</small><span class="spacer"></span>{consent}</div>
      <small role="status">{}</small>"#,
        html(&s["Model"]),
        escape(last),
        escape(&status)
    );
    if phase == "failed" {
        panel.push_str(r#"<div><button data-qf="retry">Reintentar análisis</button></div>"#)
    }
    if phase == "ready" && s["Review"].is_object() {
        panel.push_str(&quick_review(&s["Review"], count(&s["Processed"])))
    }
    if !suggestions.is_empty() {
        panel.push_str(r#"<div class="actions">"#);
        for (i, item) in suggestions.iter().enumerate() {
            let filters = entries(&item["Filters"])
                .map(|(key, value)| format!("{} = {}", escape(key), html(value)))
                .collect::<Vec<_>>()
                .join(" · ");
            let _ = write!(
                panel,
                r#"<button data-qf-index="{i}" title="Coincidencias en todo el caso">{filters} <small>({})</small>"#,
                num(&item["Count"])
            );
            if let Ok(bytes) = text(&item["LargestRecordBytes"]).parse::<u64>() {
                let _ = write!(
                    panel,
                    " <small> · Máximo por registro {} B</small>",
                    number(bytes)
                );
            }
            panel.push_str("</button>");
        }
        panel.push_str("</div>");
    }
    panel.push_str("</div>");
    Ok(panel)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proposals_merge_without_overwriting_local_changes() {
        let before = json!({"Columns":["src_ip"],"Charts":[],"Raw":true,"Notes":"initial","Filter":{"Source":"s","Member":"x","Equals":{"vendor":"example"}}});
        let proposal = json!({"columns":["action","action"],"filters":{"action":"deny"}});
        let fields = json!(["action", "src_ip", "vendor"]);
        let planned = plan(&proposal, &before, &fields).unwrap();
        assert_eq!(planned["query"]["Charts"], json!(["action"]));
        assert_eq!(planned["after"]["Raw"], false);
        assert_eq!(
            planned["after"]["Filter"]["Equals"],
            json!({"vendor":"example","action":"deny"})
        );
        let changes = &planned["changes"];
        let patch_doc = patch("a", &before, &before, changes, false).unwrap();
        assert_eq!(
            patch_doc["Equals"]["action"],
            json!({"Before":null,"After":"deny"})
        );
        let mut current = before.clone();
        current["Notes"] = json!("local edit");
        current["Filter"]["Equals"]["action"] = json!("other");
        let mut saved = planned["after"].clone();
        saved["Notes"] = json!("remote");
        let update = merge("a", &current, &before, &before, &saved, true);
        assert_eq!(update["view"], json!({"Columns":["action"],"Raw":false}));
        assert_eq!(update["filter"], json!({}));
        assert!(patch("a", &current, &saved, changes, true).is_err());
        let undo = patch("a", &saved, &saved, changes, true).unwrap();
        assert_eq!(
            undo["Equals"]["action"],
            json!({"Before":"deny","After":null})
        );
        let restore = merge("a", &saved, &saved, &saved, &before, true);
        assert_eq!(restore["filter"]["Equals"], before["Filter"]["Equals"]);
    }

    #[test]
    fn refuse_invalid_proposals() {
        let mut current = json!({"Filter":{"Equals":{}}});
        for i in 0..64 {
            current["Filter"]["Equals"][i.to_string()] = json!("n")
        }
        let fields = json!(["action"]);
        for suggestion in [
            json!({"filters":{"action":"deny"}}),
            json!({"columns":["unknown"]}),
            json!({"filters":{"action":0}}),
            json!({}),
        ] {
            assert!(plan(&suggestion, &current, &fields).is_err())
        }
        assert_eq!(number(u64::MAX), "18.446.744.073.709.551.615");
    }
}

// Copy only conversation text. Case snapshots, notes and pending UI objects stay in the tab.
#[wasm_bindgen]
pub fn ai_history(turns: &js_sys::Array) -> JsResult<JsValue> {
    let mut history = Vec::new();
    for i in turns.length().saturating_sub(3)..turns.length() {
        let turn = turns.get(i);
        let mut item = json!({});
        for key in ["question", "answer"] {
            item[key] = json!(
                js_sys::Reflect::get(&turn, &key.into())?
                    .as_string()
                    .unwrap_or_default()
            );
        }
        history.push(item);
    }
    to_js(&Value::Array(history))
}

#[wasm_bindgen]
pub fn chat_controls(
    pending_rule: bool,
    blocked: &str,
    model: &str,
    waiting: bool,
) -> JsResult<()> {
    let Some(document) = web_sys::window().and_then(|w| w.document()) else {
        return Ok(());
    };
    let Some(send) = document.get_element_by_id("sendChat") else {
        return Ok(());
    };
    let problem = if pending_rule {
        "Revisa la regla pendiente antes de consultar esta vista."
    } else if !blocked.is_empty() {
        blocked
    } else if model.trim().is_empty() {
        "Elige un modelo en Configuración → Conexión de IA."
    } else {
        ""
    };
    if let Some(config) = document.get_element_by_id("chatConfig") {
        config.set_text_content(Some(problem))
    }
    if let Some(status) = document.get_element_by_id("chatStatus") {
        status.set_text_content(Some(if waiting { "Pensando…" } else { "" }))
    }
    if let Some(cancel) = document.get_element_by_id("cancelChat") {
        if waiting {
            cancel.remove_attribute("hidden")?
        } else {
            cancel.set_attribute("hidden", "")?
        }
    }
    if waiting || !problem.is_empty() {
        send.set_attribute("disabled", "")?
    } else {
        send.remove_attribute("disabled")?
    }
    Ok(())
}

#[wasm_bindgen]
pub fn chat_button(button: &web_sys::Element, total: Option<f64>, error: &str) -> JsResult<()> {
    let label = if total.is_some() {
        "Ver panel"
    } else if !error.is_empty() {
        "Recalcular panel"
    } else {
        "Generando panel…"
    };
    button.set_text_content(Some(label));
    if total.is_none() && error.is_empty() {
        button.set_attribute("disabled", "")?
    } else {
        button.remove_attribute("disabled")?
    }
    if let Some(parent) = button.closest(".stack")?
        && let Some(state) = parent.query_selector(".panel-state")?
    {
        let text = total.map(|n| format!("{} eventos en el panel", number(n as u64)));
        state.set_text_content(Some(text.as_deref().unwrap_or(error)))
    }
    Ok(())
}

#[wasm_bindgen]
pub fn chat_turn(
    question: &str,
    tab: &str,
    answer: Option<String>,
    warning: Option<String>,
    metrics: Option<String>,
) -> String {
    let heading = format!(
        r#"<strong class="break">{}</strong><small class="break">Asistente · {}</small>"#,
        escape(question),
        escape(tab)
    );
    let Some(answer) = answer else {
        return format!(r#"<div class="stack" id="pendingTurn">{heading}</div>"#);
    };
    let warning = warning
        .filter(|s| !s.is_empty())
        .map(|s| format!(r#"<p class="break" role="status">{}</p>"#, escape(&s)))
        .unwrap_or_default();
    format!(
        "{heading}<pre>{}</pre>{warning}<small>{}</small>",
        escape(&answer),
        escape(metrics.as_deref().unwrap_or_default())
    )
}

#[wasm_bindgen]
pub fn chat_markup(bot: &str, close: &str, next: &str) -> String {
    format!(
        r#"<div class="row chat-head">{bot}<h2>Asistente IA</h2><span class="spacer"></span><button class="quiet" id="hideChat" title="Cerrar (Esc)" aria-label="Cerrar chat">{close}</button></div>
  <div id="scope" class="break"></div>
  <div id="answers" class="stack" role="log" aria-live="polite"></div>
  <p id="chatStatus" class="muted" role="status"></p><p id="chatError" class="error" role="alert"></p>
  <form class="compose stack">
  <p id="chatConfig" class="muted" role="status"></p>
  <textarea id="question" aria-label="Pregunta" aria-describedby="chatSharing" placeholder="Pregunta por los eventos o pide un panel…" rows="3" required maxlength="2400"></textarea>
  <small id="chatSharing">Se comparte tu pregunta, el historial reciente y agregados que pueden incluir IP con el proveedor configurado.</small>
  <div class="row"><button type="button" id="forget" class="quiet">Borrar chat</button><span class="spacer"></span><button type="button" id="cancelChat" hidden>Cancelar</button><button id="sendChat" title="Ctrl + Intro" aria-keyshortcuts="Control+Enter Meta+Enter" class="primary"><span>Enviar</span> {next}</button></div></form>"#
    )
}

#[cfg(test)]
#[test]
fn chat_text_is_escaped() {
    let result = chat_turn("<b>", "a&b", Some("1 < 2".into()), Some("<p>".into()), None);
    assert!(!result.contains("<b>"));
    assert!(
        result.contains("a&amp;b") && result.contains("1 &lt; 2") && result.contains("&lt;p&gt;")
    );
}
