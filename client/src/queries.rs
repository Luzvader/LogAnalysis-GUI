//! Browser filter state and validation. JavaScript binds the resulting markup to the DOM.
#[path = "../../src/query/input.rs"]
mod input;
use crate::escape;
use input::{Decimal, session_id, zone_seconds};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

const PHASES: &[(&str, &str)] = &[
    ("start", "Inicio"),
    ("interim", "Intermedio"),
    ("end", "Cierre"),
    ("unknown", "Sin fase reconocida"),
];
const CLOCKS: &[(&str, &str)] = &[
    ("", "Fecha del evento"),
    ("generated", "Generación"),
    ("start", "Inicio"),
    ("end", "Cierre"),
    ("received", "Recepción"),
];

type JsResult<T> = Result<T, JsValue>;
use crate::{from_js as read, to_js as write};
pub(super) fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}
pub(super) fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
pub(super) fn strings(v: &Value) -> Vec<&str> {
    list(v).iter().filter_map(Value::as_str).collect()
}
pub(super) fn seconds(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or_default()
}
pub(super) fn option(v: &str, name: &str, current: &str) -> String {
    let selected = if v == current { " selected" } else { "" };
    format!(
        r#"<option value="{}"{selected}>{}</option>"#,
        escape(v),
        escape(name)
    )
}
fn options(values: &[(&str, &str)], current: &str) -> String {
    values
        .iter()
        .map(|(key, label)| option(key, label, current))
        .collect()
}
fn sources(items: &Value, current: &str) -> String {
    list(items)
        .iter()
        .map(|s| option(text(s, "ID"), text(s, "Name"), current))
        .collect()
}

#[wasm_bindgen]
pub fn query_names() -> JsResult<JsValue> {
    write(&json!([PHASES, CLOCKS]))
}

#[wasm_bindgen]
pub fn local_stamp(sec: f64, zone: &str) -> String {
    let adjusted = sec + zone_seconds(zone).unwrap_or_default() as f64;
    let date = js_sys::Date::new(&JsValue::from_f64(adjusted * 1000.));
    if !date.get_time().is_finite() {
        return String::new();
    }
    let iso: String = date.to_iso_string().into();
    iso.chars().take(19).collect::<String>().replace('T', " ")
}
fn stamp(value: &Value, zone: &str) -> String {
    value
        .as_f64()
        .filter(|x| *x != 0.)
        .map(|sec| local_stamp(sec, zone).replace(' ', "T"))
        .unwrap_or_default()
}
pub(super) fn time_label(f: &Value) -> String {
    let zone = text(f, "Zone");
    let show = |k: &str| {
        let sec = seconds(f, k);
        if sec == 0 {
            "…".into()
        } else {
            local_stamp(sec as f64, zone)
        }
    };
    format!("{} – {} UTC{zone}", show("From"), show("To"))
}
#[wasm_bindgen]
pub fn query_interval(filter: &JsValue) -> JsResult<String> {
    Ok(time_label(&read(filter)?))
}
pub(super) fn clock_name(f: &Value) -> &'static str {
    CLOCKS
        .iter()
        .find(|(k, _)| f["TimeField"] == *k)
        .unwrap_or(&CLOCKS[0])
        .1
}
pub(super) fn number(v: &Value) -> String {
    js_sys::Number::from(v.as_f64().unwrap_or_default())
        .to_locale_string("es-ES")
        .into()
}

#[wasm_bindgen]
pub fn query_chips(
    filter: &JsValue,
    source_list: &JsValue,
    block_actions: &JsValue,
) -> JsResult<JsValue> {
    let f = read(filter)?;
    let names = read(source_list)?;
    let src = |id: &Value| {
        list(&names)
            .iter()
            .find(|s| s["ID"] == *id)
            .map(|s| text(s, "Name"))
            .unwrap_or("—")
    };
    let mut items = Vec::new();
    if !text(&f, "TimeField").is_empty() || !text(&f, "Zone").is_empty() || f["Exclusive"] == true {
        let mut clock = format!("{} · UTC{}", clock_name(&f), text(&f, "Zone"));
        if seconds(&f, "To") != 0 {
            clock.push_str(if f["Exclusive"] == true {
                " · fin excluido"
            } else {
                " · fin incluido"
            });
        }
        items.push(json!([clock, "Clock"]));
    }
    for (i, o) in list(&f["Offsets"]).iter().enumerate() {
        items.push(json!([
            format!(
                "{} · {} (fin excluido) · {:+} s",
                src(&o["Source"]),
                time_label(o),
                seconds(o, "Seconds")
            ),
            "Offsets",
            i
        ]));
    }
    for (i, c) in list(&f["Conditions"]).iter().enumerate() {
        let values = strings(&c["Values"]);
        let desc = match text(c, "Op") {
            "between" => format!("[{}]", values.join(" … ")),
            "in" => format!("en ({})", values.join(", ")),
            op => format!("{op} {}", values.first().copied().unwrap_or_default()),
        };
        items.push(json!([
            format!("{} {desc}", text(c, "Field")),
            "Conditions",
            i
        ]));
    }
    let blocked = text(&f, "Blocked");
    if !blocked.is_empty() {
        let actions = read(block_actions)?;
        let (name, values) = if blocked == "all" {
            let mut values = Vec::new();
            for action in actions
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .flat_map(strings)
            {
                if !values.contains(&action) {
                    values.push(action);
                }
            }
            ("por fabricante", values)
        } else {
            (blocked, strings(&actions[blocked]))
        };
        items.push(json!([
            format!("Bloqueos · {name} · {}", values.join(", ")),
            "Blocked"
        ]));
    }
    let c = &f["Correlation"];
    if c.is_object() {
        let mut label = format!(
            "Candidatos de #{} · {}",
            number(&c["Origin"]),
            src(&c["Source"])
        );
        if !text(c, "Member").is_empty() {
            label.push_str(&format!(" · {}", text(c, "Member")));
        }
        label.push_str(&format!(
            " · línea {} · ±{} s",
            number(&c["Line"]),
            seconds(c, "Seconds")
        ));
        if c["Session"] == true {
            label.push_str(" · misma sesión");
        }
        if c["NAT"] == true {
            label.push_str(" · incluye NAT");
        }
        items.push(json!([label, "Correlation"]));
    }
    write(&Value::Array(items))
}

#[wasm_bindgen]
pub fn remove_query_chip(filter: &JsValue, key: &str, index: usize) -> JsResult<JsValue> {
    let mut f = read(filter)?;
    let map = f.as_object_mut().ok_or("filtro inválido")?;
    match key {
        "Clock" => {
            for k in ["TimeField", "Zone", "Exclusive"] {
                map.remove(k);
            }
        }
        "Offsets" | "Conditions" => {
            if let Some(items) = map.get_mut(key).and_then(Value::as_array_mut)
                && index < items.len()
            {
                items.remove(index);
            }
        }
        "Blocked" | "Correlation" => {
            map.remove(key);
        }
        _ => return Err("filtro inválido".into()),
    }
    write(&f)
}

#[wasm_bindgen]
pub fn field_form(fields: &JsValue, actions: &JsValue) -> JsResult<String> {
    let names = strings(&read(fields)?)
        .into_iter()
        .map(|v| option(v, v, ""))
        .collect::<String>();
    let action_names = read(actions)?;
    let mut brands = action_names
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .collect::<Vec<_>>();
    brands.sort_unstable();
    let brands = brands
        .into_iter()
        .map(|v| option(v, v, ""))
        .collect::<String>();
    let phases = options(PHASES, "");
    Ok(format!(
        r#"<label>Campo<select id="field"><option value="">Sin filtro adicional</option>{names}</select></label>
    <div class="actions">
      <label>Comparación<select id="fieldOp">
        <option value="exact">Valor exacto</option><option value="in">Lista de valores</option>
        <option value=">">Mayor que</option><option value=">=">Mayor o igual</option>
        <option value="&lt;">Menor que</option><option value="&lt;=">Menor o igual</option>
        <option value="between">Intervalo inclusivo</option>
      </select></label>
      <label class="spacer"><span id="valueName">Valor exacto</span><input id="value" autocomplete="off"></label>
      <label hidden>Máximo<input id="valueMax" autocomplete="off"></label>
    </div>
    <small id="fieldHint"></small>
    <label>Bloqueos por fabricante<select id="blockSet">
      <option value="">Sin conjunto de bloqueos</option>
      <option value="all">Todos los fabricantes reconocidos</option>{brands}
    </select></label>
    <small id="blockHint"></small>
    <label>Fase de la sesión<select id="sessionPhase"><option value="">Todas</option>{phases}</select></label>
    <small>PAN TRAFFIC, FortiOS, Sophos connevent, Cisco ASA Built/Teardown y Juniper CREATE/CLOSE. Inicio, Intermedio y Cierre excluyen eventos sin fase reconocida.</small>
    <button class="primary" id="filterApply">Aplicar filtro</button>"#
    ))
}

#[wasm_bindgen]
pub fn block_hint(actions: &JsValue, chosen: &str) -> JsResult<String> {
    if chosen.is_empty() {
        return Ok("Para buscar solo deny, elige action y Valor exacto. Los conjuntos excluyen fabricantes sin correspondencia.".into());
    }
    let actions = read(actions)?;
    let sets = actions
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| chosen == "all" || *k == chosen)
        .map(|(k, v)| format!("{k} ({})", strings(v).join(", ")))
        .collect::<Vec<_>>();
    Ok(format!(
        "Sustituye el filtro de action. Sin distinguir mayúsculas. {}",
        sets.join(" · ")
    ))
}

#[wasm_bindgen]
pub fn field_hint(op: &str) -> JsResult<JsValue> {
    let (label, hint) = match op {
        "in" => (
            "Valores separados por comas",
            "Hasta 128 valores literales. Se distingue entre mayúsculas y minúsculas.",
        ),
        "exact" => (
            "Valor exacto",
            "Se distingue entre mayúsculas y minúsculas.",
        ),
        _ => (
            if op == "between" {
                "Mínimo"
            } else {
                "Número"
            },
            "Usa punto decimal. Se excluyen valores ausentes o no numéricos.",
        ),
    };
    write(&json!([op != "between", label, hint]))
}

#[wasm_bindgen]
pub fn field_values(filter: &JsValue, field: &str) -> JsResult<JsValue> {
    let f = read(filter)?;
    if let Some(condition) = list(&f["Conditions"]).iter().find(|c| c["Field"] == field) {
        let values = &condition["Values"];
        let lower = if condition["Op"] == "in" {
            strings(values).join(", ")
        } else {
            values[0].as_str().unwrap_or_default().into()
        };
        write(&json!([
            condition["Op"],
            lower,
            values[1].as_str().unwrap_or_default()
        ]))
    } else {
        write(&json!(["exact", text(&f["Equals"], field), ""]))
    }
}

fn edit_field(mut f: Value, form: &Value) -> Result<Value, &'static str> {
    let field = text(form, "Field");
    let op = text(form, "Op");
    let value = text(form, "Value");
    let blocked = text(form, "Blocked");
    if field.is_empty() && (!value.is_empty() || op != "exact") {
        return Err("Elige primero un campo.");
    }
    let mut equals = f["Equals"].as_object().cloned().unwrap_or_default();
    let mut conditions = list(&f["Conditions"]).to_vec();
    conditions.retain(|c| c["Field"] != field && (blocked.is_empty() || c["Field"] != "action"));
    if !blocked.is_empty() {
        equals.remove("action");
    }
    if !field.is_empty() && op == "exact" {
        if equals.len() >= 64 && !equals.contains_key(field) {
            return Err("Quita un filtro de campo antes de añadir otro.");
        }
        equals.insert(field.to_owned(), value.into());
    } else if !field.is_empty() {
        if conditions.len() >= 64 {
            return Err("Se admiten hasta 64 comparaciones.");
        }
        let mut values = if op == "in" {
            value.split(',').map(str::trim).collect()
        } else {
            vec![value.trim()]
        };
        if op == "between" {
            values.push(text(form, "Upper").trim());
        }
        if values.len() > 128 || values.iter().any(|v| v.is_empty()) {
            return Err("Indica entre 1 y 128 valores sin elementos vacíos.");
        }
        if op == "in" {
            if values.iter().any(|v| v.len() > 4096) {
                return Err("Cada elemento admite hasta 4096 bytes.");
            }
        } else {
            if values.iter().any(|v| Decimal::parse(v).is_none()) {
                return Err("Indica números de hasta 64 caracteres con punto decimal opcional.");
            }
            if op == "between" && Decimal::parse(values[0]) > Decimal::parse(values[1]) {
                return Err("El máximo es menor que el mínimo.");
            }
        }
        conditions.push(json!({"Field":field,"Op":op,"Values":values}));
        equals.remove(field);
    }
    let obj = f.as_object_mut().ok_or("Filtro inválido.")?;
    obj.insert("Equals".into(), Value::Object(equals));
    if conditions.is_empty() {
        obj.remove("Conditions");
    } else {
        obj.insert("Conditions".into(), Value::Array(conditions));
    }
    f["Blocked"] = blocked.into();
    f["Session"] = text(form, "Session").into();
    Ok(f)
}

#[wasm_bindgen]
pub fn filter_by_field(filter: &JsValue, form: &JsValue) -> JsResult<JsValue> {
    write(&edit_field(read(filter)?, &read(form)?)?)
}

#[wasm_bindgen]
pub fn clock_form(filter: &JsValue) -> JsResult<String> {
    let f = read(filter)?;
    let names = options(CLOCKS, text(&f, "TimeField"));
    let zone = text(&f, "Zone");
    let from = stamp(&f["From"], zone);
    let to = stamp(&f["To"], zone);
    let zone = if zone.is_empty() {
        "+00:00".to_owned()
    } else {
        escape(zone)
    };
    let exclusive = if f["Exclusive"] == true {
        "selected"
    } else {
        ""
    };
    let open = if list(&f["Offsets"]).is_empty() {
        ""
    } else {
        "open"
    };
    Ok(format!(
        r#"<div class="actions">
    <label>Campo temporal<select id="timeField">{names}</select></label>
    <label>Zona UTC fija<input id="timeZone" list="zones" value="{zone}" maxlength="6" placeholder="+01:00"></label>
    <datalist id="zones"><option value="+00:00">UTC</option><option value="+01:00">CET</option><option value="+02:00">CEST</option></datalist>
    <label>Fin<select id="timeEnd"><option value="inclusive">Incluido</option><option value="exclusive" {exclusive}>Excluido</option></select></label>
    </div>
    <div class="actions">
    <label>Desde · incluido<input type="datetime-local" step="1" id="from" value="{from}"></label>
    <label>Hasta<input type="datetime-local" step="1" id="to" value="{to}"></label>
    </div>
    <small>Ventana al segundo. La zona se aplica a los límites y al gráfico, sin cambio estacional automático. Se asume UTC si falta zona en el registro. Las fechas originales se conservan.</small>
    <small id="clockHint"></small>
    <details {open}><summary>Corregir el reloj de una fuente</summary>
      <div class="stack">
        <small>Se suman segundos al campo elegido. Cada tramo usa la hora original en UTC, desde incluido y hasta excluido. Deja ambos extremos vacíos para toda la fuente.</small>
        <div id="clockOffsets" class="stack"></div>
        <button id="addClock">Añadir tramo</button>
      </div>
    </details>
    <button class="primary" id="filterApply">Aplicar filtro</button>"#
    ))
}

#[wasm_bindgen]
pub fn clock_hint(field: &str) -> String {
    let description = match field {
        "start" => "Inicio explícito, evento de apertura o cierre menos duración en segundos.",
        "end" => "Fin explícito o fecha de un evento reconocido de cierre.",
        "generated" => "Generación explícita, eventtime o fecha y hora del dispositivo.",
        "received" => "Recepción explícita, por ejemplo receive_time.",
        _ => "Fecha normalizada del evento.",
    };
    format!("{description} Si se aplica una ventana, se excluyen eventos sin ese instante.")
}

#[wasm_bindgen]
pub fn offset_row(offset: &JsValue, items: &JsValue) -> JsResult<String> {
    let o = read(offset)?;
    let names = sources(&read(items)?, text(&o, "Source"));
    let shift = seconds(&o, "Seconds");
    let from = stamp(&o["From"], "");
    let to = stamp(&o["To"], "");
    Ok(format!(
        r#"<label class="spacer">Fuente<select>{names}</select></label>
      <label>Corrección (s)<input type="number" step="1" min="-86400" max="86400" value="{shift}" required></label>
      <label>Desde UTC<input type="datetime-local" step="1" value="{from}"></label>
      <label>Hasta UTC<input type="datetime-local" step="1" value="{to}"></label>
      <button>Quitar tramo</button>"#
    ))
}

fn interval(form: &Value, delta: i64, exclusive: bool) -> Option<(i64, i64)> {
    let sec = |v: &Value| {
        if v.is_null() {
            return Some(0);
        }
        let ms = v.as_i64()?;
        if ms % 1000 != 0 {
            return None;
        }
        let n = ms / 1000 - delta;
        (n != 0 && (-62135596800..=253402300799).contains(&n)).then_some(n)
    };
    let from = sec(&form["From"])?;
    let to = sec(&form["To"])?;
    (from == 0 || to == 0 || to > from || to == from && !exclusive).then_some((from, to))
}

fn edit_clock(mut f: Value, form: &Value) -> Result<Value, &'static str> {
    let zone = text(form, "Zone").trim();
    let delta = zone_seconds(zone)
        .ok_or("Escribe la zona entre -14:00 y +14:00, por ejemplo +01:00 para CET.")?;
    let exclusive = form["End"] == "exclusive";
    let (from, to) = interval(form, delta, exclusive).ok_or(
        "Revisa el intervalo. El instante cero de Unix está reservado para un límite abierto.",
    )?;
    let mut offsets: Vec<Value> = Vec::new();
    for row in list(&form["Offsets"]) {
        let source = text(row, "Source");
        let err =
            "Revisa el tramo y la corrección. Se admiten hasta 86400 segundos en cada sentido.";
        let shift = row["Seconds"]
            .as_i64()
            .filter(|n| (-86400..=86400).contains(n))
            .ok_or(err)?;
        let (a, b) = interval(row, 0, true).ok_or(err)?;
        if source.is_empty() {
            return Err(err);
        }
        if offsets.iter().any(|o| {
            o["Source"] == source
                && (a == 0 || seconds(o, "To") == 0 || a < seconds(o, "To"))
                && (b == 0 || seconds(o, "From") == 0 || b > seconds(o, "From"))
        }) {
            return Err("Los tramos de una fuente no pueden solaparse.");
        }
        offsets.push(json!({"Source":source,"From":a,"To":b,"Seconds":shift}));
        if offsets.len() > 64 {
            return Err("Se admiten hasta 64 tramos de reloj.");
        }
    }
    let obj = f.as_object_mut().ok_or("Filtro inválido.")?;
    if offsets.is_empty() {
        obj.remove("Offsets");
    } else {
        obj.insert("Offsets".into(), Value::Array(offsets));
    }
    f["From"] = from.into();
    f["To"] = to.into();
    f["TimeField"] = text(form, "TimeField").into();
    f["Zone"] = if delta == 0 { "" } else { zone }.into();
    f["Exclusive"] = (exclusive && to != 0).into();
    Ok(f)
}

#[wasm_bindgen]
pub fn filter_by_clock(filter: &JsValue, form: &JsValue) -> JsResult<JsValue> {
    write(&edit_clock(read(filter)?, &read(form)?)?)
}

#[wasm_bindgen]
pub fn correlation_form(filter: &JsValue, event: &JsValue, items: &JsValue) -> JsResult<String> {
    let f = read(filter)?;
    let row = read(event)?;
    let fields = &row["Fields"];
    let mut html = String::new();
    if let Some(selected) = row["SelectedTime"].as_f64() {
        let zone = text(&f, "Zone");
        html = format!(
            "<small>{} · {} UTC{}</small>",
            clock_name(&f),
            local_stamp(selected, zone),
            escape(zone)
        );
    }
    if ["src_ip", "dst_ip"]
        .iter()
        .any(|k| text(fields, k).is_empty())
        || ["src_port", "dst_port"]
            .iter()
            .any(|k| text(fields, k).parse::<u16>().unwrap_or_default() == 0)
    {
        return Ok(html);
    }
    let session = session_id(fields);
    let (checked, session) = if session.is_empty() {
        ("disabled", "(sin identificador)".into())
    } else {
        ("checked", escape(session))
    };
    let mut description = format!(
        "{} · {} ↔ {} · {} · ",
        text(fields, "src_ip"),
        text(fields, "src_port"),
        text(fields, "dst_ip"),
        text(fields, "dst_port")
    );
    let proto = text(fields, "protocol");
    description.push_str(if proto.is_empty() {
        "protocolo desconocido"
    } else {
        proto
    });
    let description = escape(&description);
    let names = sources(&read(items)?, "");
    let clocks = options(CLOCKS, text(&f, "TimeField"));
    html.push_str(&format!(r#"<details><summary>Correlacionar este evento</summary>
    <section class="stack">
      <small class="break">{description}</small>
      <label>Buscar en<select id="corrSource"><option value="">Todas las fuentes</option>{names}</select></label>
      <div class="actions">
        <label>Campo temporal<select id="corrTime">{clocks}</select></label>
        <label>Ventana ± segundos<input type="number" id="corrSeconds" required min="0" max="86400" step="1" value="60"></label>
      </div>
      <label class="row"><input type="checkbox" id="corrNAT" checked>Incluir extremos traducidos por NAT</label>
      <label class="row"><input type="checkbox" id="corrSession" {checked}>Exigir la misma sesión {session}</label>
      <small>Busca ambos sentidos por IP y puertos, y protocolo si consta en ambos eventos. Entre sensores el identificador de sesión puede cambiar. Se sustituyen los filtros de esta pestaña y se conservan las correcciones de reloj.</small>
      <button id="correlate">Ver candidatos</button>
      <small role="alert"></small>
    </section></details>"#));
    Ok(html)
}

fn correlate(f: &Value, event: &Value, form: &Value) -> Result<Value, &'static str> {
    if event["Undated"] == true && text(form, "TimeField") == text(f, "TimeField") {
        return Err("Este evento no tiene esa fecha. Selecciona otro campo temporal.");
    }
    let mut filter = json!({"Equals":{},"Source":form["Source"],"TimeField":form["TimeField"],
        "Correlation":{"Origin":event["ID"],"Line":event["Line"],"Source":event["Source"],"Member":event["Member"],
            "Seconds":form["Seconds"],"NAT":form["NAT"],"Session":form["Session"]}});
    for key in ["Zone", "Offsets"] {
        if !f[key].is_null() {
            filter[key] = f[key].clone();
        }
    }
    Ok(filter)
}
#[wasm_bindgen]
pub fn filter_by_event(filter: &JsValue, event: &JsValue, form: &JsValue) -> JsResult<JsValue> {
    write(&correlate(&read(filter)?, &read(event)?, &read(form)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_decimal_and_list_replacement() {
        let f = json!({"Equals":{"action":"deny","bytes":"10"}});
        let mut form = json!({"Field":"bytes","Op":"between","Value":"9007199254740993","Upper":"9007199254740992","Blocked":"Palo Alto"});
        assert!(edit_field(f.clone(), &form).unwrap_err().contains("máximo"));
        form["Op"] = "in".into();
        form["Value"] = "100, 200".into();
        let selection = edit_field(f, &form).unwrap();
        assert_eq!(selection["Equals"], json!({}));
        assert_eq!(selection["Conditions"][0]["Values"], json!(["100", "200"]));
        assert_eq!(selection["Blocked"], "Palo Alto");
        assert!(
            edit_field(
                selection,
                &json!({"Field":"bytes","Op":"in","Value":"1,,3"})
            )
            .is_err()
        );
    }
    #[test]
    fn clock_segments_and_correlation_preserve_zone() {
        let mut form = json!({"From":3601000,"To":3602000,"End":"exclusive","Zone":"+01:00","TimeField":"start","Offsets":[{"Source":"a","Seconds":-60,"To":1000},{"Source":"a","Seconds":1,"From":1000}]});
        let f = edit_clock(json!({"Text":"keep"}), &form).unwrap();
        assert_eq!(f["From"], 1);
        assert_eq!(f["To"], 2);
        assert_eq!(f["Text"], "keep");
        assert_eq!(f["Offsets"][0]["To"], 1);
        let reference = json!({"ID":2,"Line":5,"Source":"a","Member":"x","Undated":true});
        assert!(correlate(&f, &reference, &form).is_err());
        let next = correlate(
            &f,
            &reference,
            &json!({"TimeField":"end","Source":"b","Seconds":20,"NAT":true}),
        )
        .unwrap();
        assert!(next["Text"].is_null());
        assert_eq!(next["Zone"], "+01:00");
        assert_eq!(next["Offsets"], f["Offsets"]);
        assert_eq!(next["Correlation"]["Origin"], 2);
        assert_eq!(next["Correlation"]["Source"], "a");
        form["Offsets"][0]["To"] = 2000.into();
        assert!(edit_clock(json!({}), &form).is_err());
        form["Offsets"] = json!([]);
        form["From"] = 3600000.into();
        assert!(edit_clock(json!({}), &form).is_err());
        for bad in ["+14:30", "-09:61", "abc", "00:00"] {
            assert_eq!(zone_seconds(bad), None);
        }
    }
    #[test]
    fn field_values_are_escaped() {
        assert_eq!(
            option("a\"", "</option>", ""),
            r#"<option value="a&quot;">&lt;/option&gt;</option>"#
        );
    }
}
