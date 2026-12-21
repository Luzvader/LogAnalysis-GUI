//! Timeline, event table, paging and chart presentation.
use crate::{
    escape, from_js,
    queries::{clock_name, list, local_stamp, number, option, seconds, strings, text, time_label},
    to_js,
};
use serde_json::{Value, json};
use std::fmt::Write;
use wasm_bindgen::prelude::*;

type JsResult<T> = Result<T, JsValue>;

use crate::shell::icon;

fn correlation_note(c: &Value) -> String {
    if !c.is_object() {
        return String::new();
    }
    let mut notes = vec![format!(
        "{} {}",
        number(&c["Sources"]),
        if c["Sources"] == 1 {
            "fuente"
        } else {
            "fuentes"
        }
    )];
    if c["IncludesOrigin"] == true {
        notes.push("incluye el evento de referencia".into());
    }
    if c["MultipleSessions"] == true {
        notes.push("varios identificadores de sesión".into());
    }
    for (field, missing) in [
        ("MissingSession", "sesión"),
        ("MissingProtocol", "protocolo"),
    ] {
        if seconds(c, field) > 0 {
            notes.push(format!("{} sin {missing}", number(&c[field])));
        }
    }
    notes.push("Comprueba duplicados y reutilización de puertos antes de atribuir.".into());
    notes.join(" · ")
}

#[wasm_bindgen]
pub fn timeline_chart(summary: &JsValue, filter: &JsValue) -> JsResult<JsValue> {
    let s = from_js(summary)?;
    let f = from_js(filter)?;
    let note = correlation_note(&s["Correlation"]);
    let mut hits = format!(
        "{} {}",
        number(&s["Total"]),
        if s["Total"] == 1 { "evento" } else { "eventos" }
    );
    if !note.is_empty() {
        hits.push_str(" · Candidatos");
    }
    let undated = seconds(&s, "Undated");
    let bins = list(&s["Bins"]);
    let peak = bins
        .iter()
        .filter_map(Value::as_i64)
        .max()
        .unwrap_or_default();
    if peak == 0 {
        let message = match undated {
            0 => String::new(),
            1 => "1 evento sin fecha utilizable.".into(),
            _ => format!("{} eventos sin fecha utilizable.", number(&s["Undated"])),
        };
        return to_js(&json!({"hits":hits,"note":note,"empty":true,"html":message}));
    }
    let h = seconds(&s, "Step");
    let start = seconds(&s, "Start");
    let zone = text(&f, "Zone");
    let show = |i: usize| local_stamp(start as f64 + (i as f64 * h as f64), zone);
    let zone = format!("UTC{}", escape(zone));
    let interval = if h >= 60 && h % 60 == 0 {
        format!("{} min", h / 60)
    } else {
        format!("{h} s")
    };
    let no_date = if undated > 0 {
        format!("{} sin fecha · ", number(&s["Undated"]))
    } else {
        String::new()
    };
    let mut html = format!(
        r#"<div class="row">{}<h3>Actividad</h3><span class="spacer"></span><small>{no_date}Intervalos de {interval} · {zone} · {}</small></div><div class="bars" role="group" aria-label="Actividad por intervalo. Pulsa o arrastra para filtrar por tiempo.">"#,
        icon("chart"),
        clock_name(&f)
    );
    for (i, count) in bins.iter().enumerate() {
        let n = count.as_i64().unwrap_or_default();
        let class = if n == peak { "peak" } else { "" };
        let height = if n > 0 {
            (n as f64 * 100. / peak as f64).max(3.)
        } else {
            0.
        };
        let at = show(i);
        let label = number(count);
        write!(html,r#"<button type="button" class="{class}" title="{at} {zone} · {label} eventos" aria-label="{at}, {label} eventos" data-bin="{i}"><i style="height:{height}%"></i></button>"#).unwrap();
    }
    html.push_str(r#"</div><div class="axis">"#);
    for i in [0, 16, 32, 48, 64, 80, 95] {
        let stamp = show(i);
        let range = if h > 900 { 5..16 } else { 11..19 };
        write!(
            html,
            "<span>{}</span>",
            stamp.get(range).unwrap_or_default()
        )
        .unwrap();
    }
    html.push_str("</div>");
    to_js(&json!({"hits":hits,"note":note,"html":html}))
}

fn interval(f: &Value, start: i64, step: i64, a: usize, b: usize) -> Option<Value> {
    if a >= 96 || b >= 96 || step <= 0 {
        return None;
    }
    let mut from = start.checked_add((a.min(b) as i64).checked_mul(step)?)?;
    let mut end = start
        .checked_add((a.max(b) as i64 + 1).checked_mul(step)?)?
        .checked_sub(1)?;
    let exclusive = f["Exclusive"] == true;
    if seconds(f, "From") != 0 {
        from = from.max(seconds(f, "From"));
    }
    if seconds(f, "To") != 0 {
        end = end.min(seconds(f, "To").checked_sub(i64::from(exclusive))?);
    }
    if end < from {
        return None;
    }
    Some(json!({"From":from,"To":end.checked_add(i64::from(exclusive))?,"Exclusive":exclusive}))
}

#[wasm_bindgen]
pub fn timeline_range(
    filter: &JsValue,
    start: f64,
    step: f64,
    a: usize,
    b: usize,
) -> JsResult<JsValue> {
    let f = from_js(filter)?;
    let Some(next) = interval(&f, start as i64, step as i64, a, b) else {
        return Ok(JsValue::NULL);
    };
    let mut preview = next.clone();
    preview["Zone"] = f["Zone"].clone();
    let mut legend = time_label(&preview);
    if next["Exclusive"] == true {
        legend.push_str(" · fin excluido");
    }
    to_js(&json!({"bounds":next,"legend":legend}))
}

fn cell(fields: &Value, key: &str, aliases: &Value) -> String {
    let value = fields.get(key).or_else(|| {
        if fields["vendor"] == "Palo Alto"
            && fields.get("future_use").is_some()
            && key.starts_with("field_")
        {
            return fields.get(aliases[text(fields, "type")][key].as_str()?);
        }
        None
    });
    let Some(val) = value.and_then(Value::as_str) else {
        return r#"<td class="muted">—</td>"#.into();
    };
    let content = escape(val);
    if key == "action" {
        let action = val.to_ascii_lowercase();
        let any = |terms: &[&str]| terms.iter().any(|prefix| action.starts_with(prefix));
        let class = if any(&[
            "deny", "reject", "block", "drop", "denied", "blocked", "reset", "discard",
        ]) {
            "bad"
        } else if any(&["allow", "accept", "permit", "pass", "built"]) {
            "good"
        } else {
            ""
        };
        format!(r#"<td><span class="tag {class}">{content}</span></td>"#)
    } else {
        let class = if key.ends_with("_ip") { "ip" } else { "" };
        format!(r#"<td class="{class}" title="{content}">{content}</td>"#)
    }
}

const PRESETS: [&str; 5] = [
    "Por revisar",
    "Sospechoso",
    "Confirmado",
    "Descartado",
    "Contexto",
];

#[wasm_bindgen]
pub fn event_detail(event: &JsValue, source: &str, categories: &JsValue) -> JsResult<String> {
    let r = from_js(event)?;
    let categories = from_js(categories)?;
    let m = &r["Mark"];
    let mut names = PRESETS.to_vec();
    for key in categories.as_object().into_iter().flat_map(|m| m.keys()) {
        if !names.contains(&key.as_str()) {
            names.push(key);
        }
    }
    let names = names
        .iter()
        .map(|name| option(name, name, ""))
        .collect::<String>();
    let category = escape(
        m["Category"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(PRESETS[0]),
    );
    let presets = PRESETS
        .iter()
        .map(|name| format!(r#"<button type="button">{name}</button>"#))
        .collect::<String>();
    let (save, remove) = if m.is_object() {
        (
            "Actualizar marca",
            r#"<button type="button" id="removeMark">Quitar marca</button>"#,
        )
    } else {
        ("Marcar relevante", "")
    };
    let undated = if r["Undated"] == true {
        " · Sin fecha utilizable"
    } else {
        ""
    };
    let mut html = format!(
        r#"<p class="break event-origin">{} {} · Línea {}{undated}</p><section class="event-original stack"><h3>Registro original</h3><pre>{}</pre></section><section id="annotate" class="stack"><form id="annotation" class="stack">
    <label>Clasificación<input list="categories" id="category" required maxlength="64" value="{category}" placeholder="Elige o escribe una categoría"></label>
    <div class="actions presets">{presets}</div><datalist id="categories">{names}</datalist>
    <label>Nota del evento<textarea id="eventNote" maxlength="2000" rows="2" placeholder="¿Por qué es relevante?">{}</textarea></label>
    <div class="actions"><button id="saveMark" class="primary">{}{save}</button>{remove}</div></form></section>
    <div class="row"><h3>Campos</h3><small>Pulsa un valor para filtrarlo</small></div><div>"#,
        escape(source),
        escape(text(&r, "Member")),
        number(&r["Line"]),
        escape(text(&r, "Raw")),
        escape(text(m, "Note")),
        icon("saved")
    );
    for (i, (k, value)) in r["Fields"].as_object().into_iter().flatten().enumerate() {
        let val = value.as_str().filter(|s| !s.is_empty()).unwrap_or("\"\"");
        write!(
            html,
            r#"<div class="detail"><span>{}</span><button data-field="{i}">{}</button></div>"#,
            escape(k),
            escape(val)
        )
        .unwrap();
    }
    html.push_str("</div>");
    Ok(html)
}

fn flag(mark: &Value, saved: &str) -> String {
    let label = if mark.is_object() {
        format!("Editar marca · {}", escape(text(mark, "Category")))
    } else {
        "Marcar como relevante".into()
    };
    format!(
        r#"<button type="button" title="{label}" aria-label="{label}" aria-pressed="{}" class="flag">{saved}</button>"#,
        mark.is_object()
    )
}

#[wasm_bindgen]
pub fn event_flag(mark: &JsValue) -> JsResult<String> {
    Ok(flag(&from_js(mark)?, &icon("saved")))
}

#[wasm_bindgen]
pub fn event_reference(origin: &JsValue, member: &str, line: f64, id: f64) -> JsResult<String> {
    let source = from_js(origin)?;
    let mut origin = text(&source, "Name").to_owned();
    if !member.is_empty() {
        origin.push_str(" / ");
        origin.push_str(member);
    }
    Ok(format!(
        "{origin} · Línea {line} · Evento #{id} · SHA-256 {}",
        text(&source, "SHA256")
    ))
}

#[wasm_bindgen]
pub fn event_rows(page: &JsValue, settings: &JsValue) -> JsResult<String> {
    let page = from_js(page)?;
    let view = from_js(settings)?;
    let f = &view["Filter"];
    let marked = f["Marked"] == true;
    let raw = view["Raw"] == true;
    if list(&page).is_empty() {
        let message = if marked && seconds(&view, "MarkCount") == 0 {
            "Aún no hay eventos relevantes. Usa el marcador de una fila del Explorador o abre el evento para clasificarlo."
        } else {
            "Ningún evento coincide con estos filtros."
        };
        return Ok(format!(r#"<p class="empty">{message}</p>"#));
    }
    let zone = text(f, "Zone");
    let clock =
        !zone.is_empty() || !text(f, "TimeField").is_empty() || !list(&f["Offsets"]).is_empty();
    let columns = strings(&view["Columns"]);
    let saved = icon("saved");
    let share = icon("share");
    let mut html = format!(
        r#"<table><thead><tr><th class="flagcell" aria-label="Marca">{saved}</th><th>Evento #</th><th>Archivo</th><th>Miembro</th><th>Línea</th>"#
    );
    if clock {
        write!(html, "<th>{} · UTC{}</th>", clock_name(f), escape(zone)).unwrap();
    }
    if marked {
        html.push_str("<th>Clasificación</th><th>Nota</th>");
    }
    if raw {
        html.push_str("<th>Registro raw</th>");
    } else {
        for key in &columns {
            write!(html, "<th>{}</th>", escape(key)).unwrap();
        }
    }
    html.push_str("</tr></thead><tbody>");
    let sources: std::collections::HashMap<_, _> = list(&view["Sources"])
        .iter()
        .map(|s| (text(s, "ID"), text(s, "Name")))
        .collect();
    for (i, row) in list(&page).iter().enumerate() {
        let mark = &row["Mark"];
        let class = if mark.is_object() { "marked" } else { "" };
        let fields = &row["Fields"];
        let warn = if !text(fields, "parse_warning").is_empty() {
            r#"<span title="Revisar el formato original" class="tag bad">!</span> "#
        } else {
            ""
        };
        let id = seconds(row, "ID");
        let name = escape(sources.get(text(row, "Source")).copied().unwrap_or("—"));
        let member = escape(text(row, "Member"));
        let display = if member.is_empty() { "—" } else { &member };
        write!(html,r#"<tr tabindex="0" data-row="{i}" class="{class}"><td class="flagcell">{}</td><td>{warn}{id}</td><td class="origin" title="{name}">{name}</td><td class="origin" title="{member}">{display}</td><td>{} <button class="copyRef quiet" aria-label="Copiar referencia del evento {id}" title="Copiar referencia">{share}</button></td>"#,flag(mark,&saved),seconds(row,"Line")).unwrap();
        if clock {
            let stamp = row["SelectedTime"]
                .as_f64()
                .map(|t| local_stamp(t, zone))
                .unwrap_or_else(|| "—".into());
            write!(html, "<td>{stamp}</td>").unwrap();
        }
        if marked {
            let note = escape(text(mark, "Note"));
            write!(html,r#"<td><span class="tag">{}</span></td><td class="eventnote" title="{note}">{}</td>"#,escape(text(mark,"Category")),if note.is_empty(){"—"}else{&note}).unwrap();
        }
        if raw {
            write!(html, r#"<td class="raw">{}</td>"#, escape(text(row, "Raw"))).unwrap();
        } else {
            for key in &columns {
                html.push_str(&cell(fields, key, &view["PANAliases"]));
            }
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table>");
    Ok(html)
}

#[wasm_bindgen]
pub fn explorer_view(settings: &JsValue, filters: &str) -> JsResult<JsValue> {
    let view = from_js(settings)?;
    let f = &view["Filter"];
    let marked = f["Marked"] == true;
    let title = if marked { "Relevantes" } else { "Explorador" };
    let raw = view["Raw"] == true;
    let order = [text(&view, "Order"), text(&view, "DefaultOrder")]
        .into_iter()
        .find(|k| !k.is_empty())
        .unwrap_or("ingest");
    let sizes = ["25", "50", "100", "250", "500"];
    let chosen = text(&view, "PageSize");
    let page_size = if sizes.contains(&chosen) {
        chosen
    } else {
        "100"
    };
    let page_options = sizes
        .iter()
        .map(|size| option(size, size, page_size))
        .collect::<String>();
    let scoped = if !text(f, "Rule").is_empty() && view["Selected"] == true {
        r#"<div class="actions"><button id="globalMatches">Ver coincidencias de todo el caso</button></div>"#
    } else {
        ""
    };
    let mut classification = String::new();
    if marked {
        let category = text(f, "Category");
        let mut categories = view["Categories"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.keys())
            .map(String::as_str)
            .collect::<Vec<_>>();
        if !category.is_empty() && !categories.contains(&category) {
            categories.push(category);
        }
        classification.push_str(r#"<div class="actions"><label class="row">Clasificación<select id="classFilter"><option value="">Todas las categorías</option>"#);
        for c in categories {
            classification.push_str(&option(c, c, category));
        }
        classification.push_str("</select></label></div>");
    }
    let traffic = if marked {
        ""
    } else {
        r#"<div id="traffic"></div>"#
    };
    let table_class = if raw { "" } else { "active" };
    let raw_class = if raw { "active" } else { "" };
    let html = format!(
        r#"<div class="title"><h1>{title}</h1><small id="hits" role="status">Contando…</small><button id="cancelQuery" class="quiet">Cancelar consulta</button><span class="spacer"></span><button id="explain">{}Explicar selección</button></div>
    <div class="query-tools"><form class="search">{}<input type="search" aria-label="Buscar en raw" value="{}" placeholder="IP o texto"><button class="primary">Buscar</button></form>{filters}</div>
    <div class="filters"></div>{scoped}{classification}
    <div class="event-pages panel actions" role="group" aria-label="Paginación de registros">
    <span id="range" role="status"></span><div class="actions page-arrows"><button id="prev" title="Página anterior" aria-label="Página anterior" disabled>{}</button><button id="next" title="Página siguiente" aria-label="Página siguiente" disabled>{}</button></div>
    <span class="spacer"></span><label class="row">Por página<select id="pageSize" aria-label="Registros por página">{page_options}</select></label>
    <label class="row">Orden<select id="recordOrder" aria-label="Orden de registros"><option value="ingest">Orden de ingesta</option><option value="chronological">Fecha ascendente</option></select></label>
    </div>
    <div id="timeline" class="chart panel"><small>Calculando actividad…</small></div>
    {traffic}
    <div class="events"><div class="event-tools"><h2 id="recordsTitle">Registros</h2><button id="focusRows" aria-pressed="false">Solo registros</button><button id="foldPages" aria-expanded="true">Paginación</button><span class="spacer"></span><div class="segment" role="group" aria-label="Vista de registros"><button id="table" class="{table_class}" aria-pressed="{}">Tabla</button><button id="raw" class="{raw_class}" aria-pressed="{raw}">Raw</button></div><button id="columns" title="Columnas visibles" aria-label="Columnas visibles">{}<span>Columnas</span></button></div><div class="scroll" tabindex="0" role="region" aria-labelledby="recordsTitle"></div></div>"#,
        icon("chart"),
        icon("search"),
        escape(text(f, "Text")),
        icon("back"),
        icon("next"),
        !raw,
        icon("columns")
    );
    to_js(
        &json!({"html":html,"order":order,"marked":marked,"pageSize":page_size.parse::<u32>().unwrap_or(100)}),
    )
}

#[wasm_bindgen]
#[derive(Default)]
pub struct Pager {
    history: Vec<(f64, f64)>,
}

#[wasm_bindgen]
impl Pager {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }
    pub fn advance(&mut self, id: f64, count: usize) {
        self.history.push((id, self.offset() + count as f64));
    }
    pub fn back(&mut self) {
        self.history.pop();
    }
    pub fn at_start(&self) -> bool {
        self.history.is_empty()
    }
    pub fn after(&self) -> f64 {
        self.history.last().map_or(0., |p| p.0)
    }
    pub fn label(&self, count: usize, undated: bool) -> String {
        if count == 0 {
            return "0 eventos".into();
        }
        let mut result = format!(
            "{} – {}",
            number(&json!(self.offset() + 1.)),
            number(&json!(self.offset() + count as f64))
        );
        if undated {
            result.push_str(" · Incluye registros sin fecha");
        }
        result
    }
}
impl Pager {
    fn offset(&self) -> f64 {
        self.history.last().map_or(0., |p| p.1)
    }
}

#[wasm_bindgen]
pub fn query_progress(
    order: &str,
    filter: &JsValue,
    position: f64,
    total: f64,
    count: usize,
) -> JsResult<String> {
    let f = from_js(filter)?;
    let chronological = order == "chronological"
        && text(&f, "TimeField").is_empty()
        && list(&f["Offsets"]).is_empty();
    let progress = if chronological {
        format!(
            "{} candidatos examinados por fecha",
            number(&json!(position))
        )
    } else {
        format!(
            "Buscando desde #{} de {}",
            number(&json!(position + 1.)),
            number(&json!(total))
        )
    };
    Ok(format!("{count} filas parciales · {progress}"))
}

#[wasm_bindgen]
pub fn dashboard_view(filters: &str) -> JsResult<String> {
    let chart = icon("chart");
    Ok(format!(
        r#"<div class="title"><h1>Paneles</h1><small id="hits" role="status">Calculando…</small><span class="spacer"></span><button id="explain" disabled>{chart}Explicar selección</button><button id="charts">{chart}Elegir gráficos</button></div>{filters}<div class="filters"></div><div id="timeline" class="chart panel"></div><div id="traffic"></div><div class="grid rank-grid"></div>"#
    ))
}

#[wasm_bindgen]
pub fn chart_panels(names: &JsValue, summary: &JsValue, interactive: bool) -> JsResult<JsValue> {
    let fields = from_js(names)?;
    let s = from_js(summary)?;
    let mut html = String::new();
    let tag = if interactive { "button" } else { "div" };
    let mut actions = Vec::new();
    for k in strings(&fields) {
        let mut values = s["Counts"][k]
            .as_object()
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        values.sort_by_key(|(_, n)| std::cmp::Reverse(n.as_i64().unwrap_or_default()));
        write!(html,r#"<article class="panel"><div class="rank-heading row"><h3 class="break">{}</h3><div class="spacer"></div><small>Frecuencia · Hasta 12 valores</small></div>"#,escape(k)).unwrap();
        if values.is_empty() {
            html.push_str(if s["Limited"][k] == true {
                "<p>Demasiados valores o textos largos. Acota los filtros.</p>"
            } else {
                "<p>Sin valores.</p>"
            });
        } else {
            let peak = values[0].1.as_f64().unwrap_or(1.).max(1.);
            for (value, n) in values {
                let width = n.as_f64().unwrap_or_default() * 100. / peak;
                let label = escape(value);
                write!(html,r#"<{tag} class="rank" title="{label}"><span>{label}</span><b>{}</b><i style="width:{width}%"></i></{tag}>"#,number(n)).unwrap();
                if interactive {
                    actions.push((k, value));
                }
            }
        }
        html.push_str("</article>");
    }
    to_js(&json!({"html":html,"actions":actions}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reversed_ranges_obey_exclusive_limits() {
        let f = json!({"From":107,"To":122,"Exclusive":true});
        assert_eq!(
            interval(&f, 100, 5, 4, 0),
            Some(json!({"From":107,"To":122,"Exclusive":true}))
        );
        assert_eq!(
            interval(&f, 100, 5, 3, 3),
            Some(json!({"From":115,"To":120,"Exclusive":true}))
        );
        assert_eq!(interval(&f, 100, 5, 5, 6), None);
    }
    #[test]
    fn cells_resolve_legacy_aliases_and_escape_values() {
        let fields = json!({"vendor":"Palo Alto","type":"TRAFFIC","future_use":"1","name":"<unsafe>","action":"deny"});
        let aliases = json!({"TRAFFIC":{"field_108":"name"}});
        assert_eq!(
            cell(&fields, "field_108", &aliases),
            r#"<td class="" title="&lt;unsafe&gt;">&lt;unsafe&gt;</td>"#
        );
        assert!(cell(&fields, "field_102", &aliases).contains("muted"));
        assert!(cell(&fields, "action", &aliases).contains("tag bad"));
    }
    #[test]
    fn cursor_and_offset_follow_page_size() {
        let mut pager = Pager::new();
        assert!(pager.at_start());
        pager.advance(200., 25);
        pager.advance(4., 3);
        assert_eq!((pager.after(), pager.offset()), (4., 28.));
        pager.back();
        assert_eq!((pager.after(), pager.offset()), (200., 25.));
        pager.back();
        assert!(pager.at_start());
    }
}
