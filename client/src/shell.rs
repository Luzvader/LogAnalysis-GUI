use crate::{
    escape, file_size, from_js,
    queries::{list, number, strings, text},
    to_js,
};
use serde_json::{Value, json};
use std::fmt::Write;
use wasm_bindgen::prelude::*;

type JsResult<T> = Result<T, JsValue>;

#[wasm_bindgen]
pub fn icon(name: &str) -> String {
    let path = match name {
        "menu" => "M3 5h18v14H3zM10 5v14",
        "saved" => "M6 4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v17l-6-4-6 4z",
        "keys" => {
            "M2 5h20v14H2zM6 9h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M6 12h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M8 15h8"
        }
        "settings" => "M3 7h4m4 0h10M3 17h10m4 0h4M7 5h4v4H7zM13 15h4v4h-4z",
        "folder" => "M3 19V5h6l2 3h10v11z",
        "down" => "m6 9 6 6 6-6",
        "plus" => "M12 5v14M5 12h14",
        "edit" => "M4 20h4L20 8l-4-4L4 16v4m9-13 4 4",
        "search" => "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",
        "share" => "M12 15V3m-5 5 5-5 5 5M4 13v7h16v-7",
        "board" => "M3 3h7v10H3zM14 3h7v6h-7zM3 17h7v4H3zM14 13h7v8h-7z",
        "shield" => "M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6",
        "bot" => "M3 5h18v12H9l-6 4zM8 10v2m4-4v6m4-4v2",
        "file" => "M5 3h9l5 5v13H5zM14 3v6h5M9 13h6m-6 4h6",
        "database" => "M3 6c0-5 18-5 18 0S3 11 3 6v12c0 5 18 5 18 0V6M3 12c0 5 18 5 18 0",
        "columns" => "M3 4h18v16H3zM9 4v16m6-16v16",
        "close" => "M6 6l12 12M18 6 6 18",
        "filter" => "M3 5h18l-7 8v5l-4 2v-7z",
        "back" => "m14 6-6 6 6 6",
        "next" => "m10 6 6 6-6 6",
        "clock" => "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 7v5l3 2",
        "download" => "M4 14v6h16v-6M12 3v12m-5-5 5 5 5-5",
        "chart" => "M4 19V9m5 10V4m5 15v-6m5 6V7",
        "raw" => "m7 6-5 6 5 6m10-12 5 6-5 6M14 3l-4 18",
        _ => return String::new(),
    };
    format!(r#"<svg aria-hidden="true" viewBox="0 0 24 24" class="icon"><path d="{path}"/></svg>"#)
}

#[wasm_bindgen]
pub fn navigation(active: &str, count: usize, marks: &str, tools: bool) -> String {
    let routes = [
        ("search", "Explorador", "search"),
        ("saved", "Relevantes", "saved"),
        ("board", "Paneles", "board"),
        ("rules", "Detecciones", "shield"),
        ("sources", "Fuentes", "database"),
        ("notes", "Notas", "file"),
    ];
    let mut html = String::new();
    for (key, label, image) in if tools { &routes[4..] } else { &routes[..4] } {
        let selected = if active == *key { "active" } else { "" };
        let suffix = match *key {
            "sources" if !active.is_empty() => format!("<small>{count}</small>"),
            "saved" if !active.is_empty() => {
                format!(r#"<small id="markedCount">{}</small>"#, escape(marks))
            }
            _ => String::new(),
        };
        write!(html,r#"<button data-route="{key}" class="{selected}" title="{label}" aria-label="{label}">{}<span>{label}</span>{suffix}</button>"#,icon(image)).unwrap();
    }
    html
}

const DEFAULTS: &[&str] = &[
    "timestamp",
    "vendor",
    "action",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "rule",
];
fn defaults<'a>(fields: &[&str], keys: &[&'a str]) -> Vec<&'a str> {
    keys.iter()
        .copied()
        .filter(|k| fields.contains(k))
        .collect()
}

#[wasm_bindgen]
pub fn default_fields(fields: &JsValue, charts: bool) -> JsResult<JsValue> {
    let names = from_js(fields)?;
    let choices = if charts {
        &["vendor", "action", "src_ip", "dst_port"][..]
    } else {
        DEFAULTS
    };
    to_js(&json!(defaults(&strings(&names), choices)))
}

fn tab_fields(fields: &Value, aliases: &Value, tab: &Value) -> Value {
    let fields = strings(fields);
    let mut columns: Vec<_> = strings(&tab["Columns"])
        .into_iter()
        .filter(|k| {
            fields.contains(k)
                || (k.starts_with("field_")
                    && aliases
                        .as_object()
                        .is_some_and(|all| all.values().any(|map| fields.contains(&text(map, k)))))
        })
        .collect();
    if columns.is_empty() {
        columns = defaults(&fields, DEFAULTS);
        if columns.len() < 4 {
            for k in &fields {
                if columns.len() >= 7 {
                    break;
                }
                if !columns.contains(k) {
                    columns.push(k);
                }
            }
        }
    }
    let charts = if tab["Charts"].is_null() {
        defaults(&fields, &["action", "vendor", "src_ip", "dst_port"])
    } else {
        strings(&tab["Charts"])
    };
    json!({"Columns":columns,"Charts":charts})
}

#[wasm_bindgen]
pub fn load_fields(fields: &JsValue, aliases: &JsValue, tab: &JsValue) -> JsResult<JsValue> {
    to_js(&tab_fields(
        &from_js(fields)?,
        &from_js(aliases)?,
        &from_js(tab)?,
    ))
}
#[wasm_bindgen]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= 60 && !name.chars().any(char::is_control)
}
#[wasm_bindgen]
pub fn tab_list(tabs: &JsValue, active: &str) -> JsResult<String> {
    let tabs = from_js(tabs)?;
    let mut html = String::new();
    for tab in list(&tabs) {
        let name = escape(text(tab, "Name"));
        let id = escape(text(tab, "ID"));
        let selected = id == active;
        let pending = if text(&tab["Filter"], "PendingRule").is_empty() {
            ""
        } else {
            " · Pendiente"
        };
        let index = if selected { 0 } else { -1 };
        write!(html,r#"<button type="button" role="tab" id="analysis-{id}" aria-controls="workspace" aria-selected="{selected}" tabindex="{index}" title="{name}">{name}{pending}</button>"#).unwrap();
    }
    Ok(html)
}

#[wasm_bindgen]
pub fn field_list(names: &JsValue, current: &JsValue, search: &str) -> JsResult<String> {
    let current = from_js(current)?;
    let names = from_js(names)?;
    let search = search.to_lowercase();
    let picked = strings(&current);
    let all = strings(&names);
    let mut seen = std::collections::HashSet::new();
    let mut html = String::new();
    for k in picked.iter().chain(&all) {
        if seen.insert(k) && k.to_lowercase().contains(&search) {
            let checked = if picked.contains(k) { "checked" } else { "" };
            let label = escape(k);
            write!(
                html,
                r#"<label><input type="checkbox" value="{label}" {checked}>{label}</label>"#
            )
            .unwrap();
        }
    }
    Ok(html)
}

#[wasm_bindgen]
pub fn notes_form() -> String {
    r#"<div class="title"><h1>Notas de investigación</h1><span class="spacer"></span><button id="save">Guardar</button></div><p>Las notas se conservan dentro del caso y de su copia exportada.</p><textarea id="notes" writingsuggestions="false" class="mono spacer" aria-label="Notas del caso" placeholder="Registra fechas, referencias a las fuentes y hallazgos…" maxlength="300000"></textarea>"#.into()
}

#[wasm_bindgen]
pub fn source_list(sources: &JsValue, buttons: &str) -> JsResult<String> {
    let src = from_js(sources)?;
    let sources = list(&src);
    let mut html = format!(
        r#"<div class="title"><h1>Fuentes</h1><small>{} archivos</small></div>{buttons}<div class="filters"></div>
 <section class="panel stack"><h2>Cobertura de campos</h2><small id="sourceCoverage" role="status">Calculando cobertura…</small><div class="stack" id="sourceCoverageFields"></div></section>
 <p>El hash SHA-256 se calcula sobre los bytes originales. Al exportar y restaurar el caso se vuelve a verificar.</p>"#,
        sources.len()
    );
    for (i, s) in sources.iter().enumerate() {
        write!(html,r#"<article class="panel stack"><div class="title">{}<h3 class="break">{}</h3><span class="spacer"></span><button data-source="{i}">Ver eventos {}</button></div><p>{} · {} eventos</p><pre>{}</pre></article>"#,icon("file"),escape(text(s,"Name")),icon("next"),file_size(s["Size"].as_f64().unwrap_or_default()),number(&s["Count"]),escape(text(s,"SHA256"))).unwrap();
    }
    Ok(html)
}
#[wasm_bindgen]
pub fn rule_editor(total: &str, buttons: &str) -> String {
    let shield = icon("shield");
    format!(
        r#"<div class="title"><h1>Detecciones</h1><small id="rulesCount"></small></div>{buttons}<div class="filters"></div>
 <div class="grid rule-layout"><article class="panel stack"><h2>Editor de reglas</h2>
 <div class="row"><label class="spacer">Nombre<input id="ruleName" maxlength="80" value="Tráfico denegado"></label><label>Formato<select id="kind"><option value="sigma">Sigma</option><option value="yara">YARA</option></select></label></div>
 <textarea id="code" class="mono" aria-label="Código de la regla" rows="13" spellcheck="false"></textarea>
 <p>Sigma usa los campos extraídos y YARA el texto raw. Se admite un subconjunto de cada lenguaje.</p>
 <div class="stack"><strong>Ejecutar en todo el caso · {total} eventos</strong><small id="scanScope" role="status"></small></div>
 <div class="actions"><button id="readRule">Cargar archivo</button><input id="ruleFile" type="file" hidden accept=".yml,.yaml,.yar,.yara,.txt"><button id="scan" class="primary">{shield}Ejecutar y guardar</button></div>
 <small id="credit" class="break" aria-live="polite"></small>
 <section id="runResult" class="stack" hidden><h3 id="runName" class="break"></h3><p id="runTotals" role="status"></p><div class="actions"><button id="viewSelection" class="primary" aria-describedby="runTotals">Ver coincidencias en esta selección</button><button id="viewGlobal" aria-describedby="runTotals">Ver coincidencias de todo el caso</button></div></section>
 <h2>Reglas del caso</h2><p>Si repites un nombre se actualiza esa regla.</p><div id="caseRules" class="stack"></div></article>
 <article class="panel stack"><div class="row"><h2>Biblioteca local</h2><small id="localCount" aria-live="polite"></small></div>
 <small id="libraryCoverage" role="status">Calculando cobertura…</small>
 <div class="row"><input type="search" class="spacer" id="ruleSearch" aria-label="Buscar regla" placeholder="Regla, campo o autor"><select id="ruleOrigin" aria-label="Origen de reglas"><option value="">Todo origen</option></select></div>
 <label class="available"><input type="checkbox" id="onlyAvailable" disabled> Solo con algún valor en cada campo de la selección</label>
 <div id="library" class="stack" aria-label="Plantillas instaladas"></div></article></div>"#
    )
}
#[wasm_bindgen]
pub fn sample_rule(kind: &str) -> String {
    if kind == "yara" {
        r#"rule TraficoDenegado {
  strings:
    $deny = "deny" nocase
    $drop = "drop" nocase
  condition:
    any of them
}"#
    } else {
        r#"title: Tráfico denegado
logsource:
  category: firewall
detection:
  bloqueo:
    action: [deny, drop, block, denied]
  condition: bloqueo"#
    }
    .into()
}
#[wasm_bindgen]
pub fn has_selection(filter: &JsValue) -> JsResult<bool> {
    let f = from_js(filter)?;
    Ok([
        "Source",
        "Member",
        "Text",
        "Category",
        "Session",
        "PendingRule",
        "Blocked",
    ]
    .iter()
    .any(|k| !text(&f, k).is_empty())
        || ["From", "To"]
            .iter()
            .any(|k| f[k].as_i64().unwrap_or_default() != 0)
        || f["Marked"] == true
        || !list(&f["Conditions"]).is_empty()
        || !f["Correlation"].is_null()
        || f["Equals"].as_object().is_some_and(|obj| !obj.is_empty()))
}
#[wasm_bindgen]
pub fn rule_credit(rule: &JsValue, names: &JsValue) -> JsResult<String> {
    let r = from_js(rule)?;
    let fields = from_js(names)?;
    let names = strings(&fields);
    let mut parts = Vec::new();
    let source = text(&r, "Origin");
    if !matches!(source, "" | "LogAnalysis") {
        parts.push(format!("{source} · DRL 1.1"));
    }
    if !text(&r, "Author").is_empty() {
        parts.push(text(&r, "Author").into());
    }
    if strings(&r["Fields"])
        .iter()
        .any(|g| !g.split('|').any(|k| names.contains(&k)))
    {
        parts.push("Si faltan columnas, adapta los campos al caso o reimporta su ZIP para reconstruir el índice.".into());
    }
    Ok(parts.join(" · "))
}

fn coverage(label: &str, field: &Value, total: &Value) -> String {
    let mut detail = vec![];
    for (k, one, many) in [
        ("Empty", "vacío", "vacíos"),
        ("Absent", "ausente", "ausentes"),
        ("Unusable", "sin fecha utilizable", "sin fecha utilizable"),
    ] {
        if field[k].as_i64().unwrap_or_default() > 0 {
            detail.push(format!(
                "{} {}",
                number(&field[k]),
                if field[k] == 1 { one } else { many }
            ));
        }
    }
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(" ({})", detail.join(" · "))
    };
    format!(
        "{label}: {} de {}{suffix}",
        number(&field["NonEmpty"]),
        number(total)
    )
}
#[wasm_bindgen]
pub fn coverage_text(label: &str, field: &JsValue, total: &JsValue) -> JsResult<String> {
    Ok(coverage(label, &from_js(field)?, &from_js(total)?))
}
#[wasm_bindgen]
pub fn library_rows(
    library: &JsValue,
    counts: &JsValue,
    term: &str,
    origin: &str,
    available: bool,
) -> JsResult<String> {
    let library = from_js(library)?;
    let counts = from_js(counts)?;
    let has_total = counts["Total"].as_i64().unwrap_or_default() > 0;
    let term = term.trim().to_lowercase();
    let mut html = String::new();
    for (i, r) in list(&library).iter().enumerate() {
        if !origin.is_empty() && r["Origin"] != origin {
            continue;
        }
        let mut groups = strings(&r["Fields"]);
        if !term.is_empty()
            && !["Name", "Kind", "Description", "Author", "Origin"]
                .iter()
                .map(|k| text(r, k))
                .chain(groups.iter().copied())
                .any(|v| v.to_lowercase().contains(&term))
        {
            continue;
        }
        if groups.is_empty() {
            groups.push("raw");
        }
        let missing = has_total
            && groups.iter().any(|g| {
                counts["Fields"][*g]["NonEmpty"]
                    .as_u64()
                    .unwrap_or_default()
                    == 0
            });
        if available && missing {
            continue;
        }
        let labels = groups
            .iter()
            .map(|group| {
                let label = if *group == "raw" {
                    "Texto original (raw)".into()
                } else {
                    group.replace('|', " o ")
                };
                if has_total {
                    coverage(&label, &counts["Fields"][*group], &counts["Total"])
                } else {
                    label
                }
            })
            .collect::<Vec<_>>()
            .join("  ·  ");
        let mut author = escape(text(r, "Origin"));
        if !text(r, "Author").is_empty() && r["Origin"] != r["Author"] {
            author.push_str(" · ");
            author.push_str(&escape(text(r, "Author")));
        }
        let class = if missing { " missing" } else { "" };
        write!(html,r#"<button class="template" data-template="{i}"><span class="tag">{}</span><strong>{}</strong><small>{}</small><small class="coverage-fields mono{class}">{}</small><small>{author}</small></button>"#,escape(text(r,"Kind")),escape(text(r,"Name")),escape(text(r,"Description")),escape(&labels)).unwrap();
    }
    Ok(html)
}

#[test]
fn view_defaults_and_aliases() {
    assert_eq!(
        tab_fields(
            &json!(["extra", "vendor", "action"]),
            &json!({}),
            &json!({})
        )["Columns"],
        json!(["vendor", "action", "extra"])
    );
    let tab = json!({"Columns":["field_9"],"Charts":[]});
    assert_eq!(
        tab_fields(
            &json!(["rule"]),
            &json!({"TRAFFIC":{"field_9":"rule"}}),
            &tab
        ),
        tab
    );
    assert!(!valid_name("a\nb"));
    assert!(valid_name("análisis"));
}
