//! Per-tab filters, traffic comparison, closure audit and presentation.
use crate::{escape, from_js, to_js};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;
use web_sys::Element;

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn count(v: &Value) -> u64 {
    v.as_u64().unwrap_or_default()
}
fn rows(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}
fn entries(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flatten()
}

// Counters arrive as decimal strings. Going through JS Number would lose
// low bits even before computing a difference between two groups.
fn bytes(v: &Value) -> u128 {
    text(v).parse().unwrap_or_default()
}
fn number(n: impl ToString) -> String {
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
fn diff(b: u128, a: u128) -> String {
    let sign = if b < a { "-" } else { "" };
    format!("{sign}{}", number(b.abs_diff(a)))
}

fn source(sources: &Value, id: &str) -> String {
    sources[id]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("—")
        .into()
}
fn location(sources: &Value, item: &Value) -> String {
    let mut label = source(sources, text(&item["Source"]));
    if let Some(member) = item["Member"].as_str().filter(|s| !s.is_empty()) {
        label.push_str(" / ");
        label.push_str(member);
    }
    label
}

fn selection(context: &Value) -> String {
    let f = &context["filter"];
    let mut parts = Vec::new();
    if !text(&f["Source"]).is_empty() {
        parts.push(location(&context["sources"], f));
    }
    if !text(&context["time"]).is_empty() {
        parts.push(text(&context["time"]).into());
    }
    let phase = text(&f["Session"]);
    if !phase.is_empty() {
        parts.push(format!("Sesión · {}", text(&context["phases"][phase])));
    }
    if !text(&f["Text"]).is_empty() {
        parts.push(format!("Texto · {}", text(&f["Text"])));
    }
    if !text(&f["Category"]).is_empty() {
        parts.push(text(&f["Category"]).into());
    } else if f["Marked"] == true {
        parts.push("Relevantes".into());
    }
    if !text(&f["Rule"]).is_empty() {
        parts.push(format!("Regla · {}", text(&f["Rule"])));
    }
    for (field, v) in entries(&f["Equals"]) {
        parts.push(format!("{field} = {}", text(v)));
    }
    parts.extend(
        rows(&context["advanced"])
            .iter()
            .map(|s| text(s).to_string()),
    );
    if parts.is_empty() {
        "Todos los eventos".into()
    } else {
        escape(&parts.join(" · "))
    }
}

fn group(label: &str, g: &Value) -> String {
    let measured = count(&g["Measured"]);
    let amount = if measured > 0 {
        format!("{} bytes", number(bytes(&g["Bytes"])))
    } else {
        "Sin datos medibles".into()
    };
    format!(
        "{label}{amount} · {} de {} registros con ambas IP y contador utilizable",
        number(measured),
        number(count(&g["Events"]))
    )
}
fn status(data: &Value) -> String {
    let a = &data["A"];
    let b = &data["B"];
    if b.is_null() {
        return group("", a);
    }
    let mut line = format!("{}\n{}", group("Grupo A · ", a), group("Grupo B · ", b));
    if count(&a["Measured"]) > 0 && count(&b["Measured"]) > 0 {
        line.push_str(&format!(
            "\nDiferencia entre grupos B − A · {} bytes",
            diff(bytes(&b["Bytes"]), bytes(&a["Bytes"]))
        ));
    }
    line
}

fn amount(n: u64, value: u128, max: u128, closures: bool) -> String {
    if n == 0 {
        return "<td>—</td>".into();
    }
    let unit = if closures {
        "cierres únicos"
    } else {
        "registros"
    };
    let scale = value
        .saturating_mul(10000)
        .checked_div(max)
        .unwrap_or_default() as f64
        / 100.;
    format!(
        r#"<td title="{} {unit}"><meter min="0" max="100" value="{scale}" aria-label="Suma relativa"></meter>{}</td>"#,
        number(n),
        number(value)
    )
}

fn table(data: &Value, closures: bool) -> String {
    let pairs = rows(&data["Pairs"]);
    let Some(top) = pairs.first() else {
        return "No hay registros con una pareja de IP y un contador utilizable para esta métrica."
            .into();
    };
    let compare = !data["B"].is_null();
    let largest = bytes(&top["ABytes"]).max(bytes(&top["BBytes"]));
    let mut ranked = format!(
        "{} de {} parejas · máximo 50 por suma",
        number(pairs.len()),
        number(count(&data["TotalPairs"]))
    );
    if compare {
        ranked.push_str(", mayor de A y B");
    } else if let Some(second) = pairs.get(1) {
        ranked.push_str(&format!(
            " · Ventaja del primer puesto sobre el segundo · {} bytes",
            diff(bytes(&top["ABytes"]), bytes(&second["ABytes"]))
        ));
    }
    let mut html = format!(
        r#"<small>{ranked}</small><div class="traffic-results"><table aria-label="Suma de bytes por pareja de IP">
    <thead><tr><th scope="col">IP de origen</th><th scope="col">IP de destino</th>"#
    );
    html.push_str(if compare {r#"<th scope="col">Bytes A</th><th scope="col">Bytes B</th><th scope="col">Diferencia B − A</th>"#}
        else {r#"<th scope="col">Bytes</th>"#});
    if closures {
        html.push_str(if compare {
            r#"<th scope="col">Sesiones A / B</th>"#
        } else {
            r#"<th scope="col">Sesiones</th>"#
        });
    }
    html.push_str("</tr></thead><tbody>");
    for pair in pairs {
        let a = count(&pair["AEvents"]);
        let b = count(&pair["BEvents"]);
        let av = bytes(&pair["ABytes"]);
        let bv = bytes(&pair["BBytes"]);
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td>",
            escape(text(&pair["Source"])),
            escape(text(&pair["Destination"]))
        ));
        html.push_str(&amount(a, av, largest, closures));
        if compare {
            html.push_str(&amount(b, bv, largest, closures));
            let delta = if a > 0 && b > 0 {
                diff(bv, av)
            } else {
                "—".into()
            };
            html.push_str(&format!("<td>{delta}</td>"));
        }
        if closures {
            let other = if compare {
                format!(" / {}", number(b))
            } else {
                String::new()
            };
            html.push_str(&format!("<td>{}{other}</td>", number(a)));
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table></div>");
    html
}

fn sensor_label(sensor: &str, sources: &Value) -> String {
    if let Some((brand, tail)) = sensor.split_once(" · ") {
        let id = tail.split_once(" / ").map_or(tail, |(id, _)| id);
        if id.len() == 26
            && id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || matches!(c, b'2'..=b'7'))
        {
            return format!("{brand} · {}{}", source(sources, id), &tail[id.len()..]);
        }
    }
    sensor.into()
}

fn audit(info: &Value, index: usize, sources: &Value) -> String {
    let mut html = String::from(r#"<div class="break">"#);
    let label = if index == 0 { "A" } else { "B" };
    if let Some(options) = info["Sensors"]
        .as_object()
        .filter(|items| !items.is_empty())
    {
        html.push_str(&format!(
            r#"<label>Sensor {label}<select data-sensor="{index}">"#
        ));
        for (sensor, n) in options {
            let selected = if sensor == text(&info["Sensor"]) {
                " selected"
            } else {
                ""
            };
            html.push_str(&format!(
                r#"<option value="{}"{selected}>{} ({})</option>"#,
                escape(sensor),
                escape(&sensor_label(sensor, sources)),
                number(count(n))
            ));
        }
        html.push_str("</select></label>");
    }
    let duplicates = count(&info["Duplicates"]);
    html.push_str(&format!(
        "{} cierres únicos · {} sin cierre · {} cierres de otros sensores · {} duplicados",
        number(count(&info["Unique"])),
        number(count(&info["NotClosures"])),
        number(count(&info["OtherSensors"])),
        number(duplicates)
    ));
    if duplicates > 0 {
        let skip = count(&info["Skip"]);
        let excluded = rows(&info["Excluded"]);
        let open = if skip != 0 { " open" } else { "" };
        html.push_str(&format!(
            "<details{open}><summary>Revisar duplicados excluidos · {}–{}</summary>",
            number(skip + 1),
            number(skip + excluded.len() as u64)
        ));
        let reference = |item: &Value| {
            format!(
                "{} · línea {} · evento {}",
                escape(&location(sources, item)),
                count(&item["Line"]),
                count(&item["ID"])
            )
        };
        for row in excluded {
            html.push_str(&format!(
                "<p>{} · se conserva {}</p>",
                reference(&row["Duplicate"]),
                reference(&row["Original"])
            ));
        }
        if skip > 0 {
            html.push_str(&format!(
                r#"<button data-previous="{index}">Anteriores</button>"#
            ));
        }
        if skip + 50 < duplicates {
            html.push_str(&format!(
                r#"<button data-next="{index}">Siguientes</button>"#
            ));
        }
        html.push_str("</details>");
    }
    html.push_str("</div>");
    html
}

fn element(root: &Element, key: &str) -> Result<Element, JsValue> {
    root.query_selector(&format!("[data-traffic-{key}]"))?
        .ok_or_else(|| js_sys::Error::new("Falta un control de tráfico").into())
}

#[wasm_bindgen]
pub struct TrafficView {
    context: Value,
    pinned: Option<(Value, String)>,
    open: bool,
    metric: String,
    mode: String,
    sensors: [String; 2],
    skip: [u64; 2],
}

impl Default for TrafficView {
    fn default() -> Self {
        Self {
            context: Value::Null,
            pinned: None,
            open: false,
            metric: "total".into(),
            mode: "rows".into(),
            sensors: Default::default(),
            skip: [0; 2],
        }
    }
}

impl TrafficView {
    fn mount_context(&mut self, context: Value) {
        if self.context["filter"] != context["filter"] {
            self.sensors[usize::from(self.pinned.is_some())].clear();
        }
        self.context = context;
        self.skip = [0; 2];
    }

    fn set_pin(&mut self, on: bool) {
        let live = self.sensors[usize::from(self.pinned.is_some())].clone();
        self.pinned = on.then(|| (self.context["filter"].clone(), selection(&self.context)));
        self.sensors = [live.clone(), if on { live } else { String::new() }];
        self.skip = [0; 2];
    }

    fn criteria(&self) -> Value {
        let current = &self.context["filter"];
        let (a, b) = match &self.pinned {
            Some((group, _)) => (group, current),
            None => (current, &Value::Null),
        };
        json!({"Traffic":{"A":a,"B":b,"Metric":self.metric,"Mode":self.mode,"Sensor":self.sensors,"Skip":self.skip}})
    }

    fn update_selection(&self, container: &Element) -> Result<(), JsValue> {
        let pin = element(container, "pin")?;
        let clear = element(container, "clear")?;
        let label = element(container, "selection")?;
        if let Some((_, saved)) = &self.pinned {
            pin.set_text_content(Some("Reemplazar grupo A con esta selección"));
            clear.remove_attribute("hidden")?;
            label.set_inner_html(&format!(
                "<strong>Grupo A · {}</strong> {saved}<br><strong>Grupo B</strong> {}",
                escape(text(&self.context["name"])),
                selection(&self.context)
            ));
        } else {
            pin.set_text_content(Some("Fijar esta selección como grupo A"));
            clear.set_attribute("hidden", "")?;
            label.set_text_content(Some("Fija el grupo A y cambia los filtros de esta pestaña para compararlo con la selección actual."));
        }
        Ok(())
    }

    fn panel(&self) -> String {
        let phases = r#"<div><button class="quiet" type="button" data-phase-coverage>Ver cobertura de fases por fuente</button><div class="break" role="status"></div></div>"#;
        let (inside, outside) = if text(&self.context["filter"]["Session"]).is_empty() {
            (phases, "")
        } else {
            ("", phases)
        };
        let open = if self.open { " open" } else { "" };
        let selected = |name: &str| {
            if self.metric == name || self.mode == name {
                " selected"
            } else {
                ""
            }
        };
        let [total, sent, received, rows, closures] =
            ["total", "sent", "received", "rows", "closures"].map(selected);
        format!(
            r#"<details class="panel traffic-panel"{open}>
    <summary>Tráfico por pareja de IP</summary>
    <div class="stack">
      <div class="actions">
        <label>Suma de bytes<select data-traffic-metric>
          <option value="total"{total}>Total · ambos sentidos</option><option value="sent"{sent}>Enviados · origen → destino</option>
          <option value="received"{received}>Recibidos · destino → origen</option></select></label>
        <label>Contabilizar<select data-traffic-mode>
          <option value="rows"{rows}>Todos los registros seleccionados</option><option value="closures"{closures}>Sesiones · cierres únicos por sensor</option></select></label>
        <button type="button" data-traffic-pin></button>
        <button type="button" class="quiet" data-traffic-clear>Quitar grupo A</button>
      </div>
      <small data-traffic-selection class="break"></small>
      <small data-traffic-policy></small>
      <p data-traffic-status role="status"></p>
      <div data-traffic-audit></div>
      <div data-traffic-table></div>
    </div>
  {inside}</details>{outside}"#
        )
    }
}

#[wasm_bindgen]
impl TrafficView {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mount(&mut self, container: &Element, context: &JsValue) -> Result<bool, JsValue> {
        self.mount_context(from_js(context)?);
        container.set_inner_html(&self.panel());
        self.update_selection(container)?;
        Ok(self.open)
    }

    pub fn toggle(&mut self, open: bool) -> bool {
        let changed = self.open != open;
        self.open = open;
        changed
    }

    pub fn change(&mut self, target: &Element) -> bool {
        let Some(select) = target.dyn_ref::<web_sys::HtmlSelectElement>() else {
            return false;
        };
        if target.has_attribute("data-traffic-metric") {
            self.metric = select.value();
        } else if target.has_attribute("data-traffic-mode") {
            self.mode = select.value();
        } else if let Some(i) = target
            .get_attribute("data-sensor")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&i| i < 2)
        {
            self.sensors[i] = select.value();
            self.skip[i] = 0;
            return true;
        } else {
            return false;
        }
        self.skip = [0; 2];
        true
    }

    pub fn click(&mut self, container: &Element, target: &Element) -> Result<bool, JsValue> {
        if target.has_attribute("data-traffic-pin") || target.has_attribute("data-traffic-clear") {
            self.set_pin(target.has_attribute("data-traffic-pin"));
            self.update_selection(container)?;
            return Ok(true);
        }
        for key in ["data-previous", "data-next"] {
            if let Some(i) = target
                .get_attribute(key)
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&i| i < 2)
            {
                self.skip[i] = if key == "data-next" {
                    self.skip[i] + 50
                } else {
                    self.skip[i].saturating_sub(50)
                };
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn begin(&self, container: &Element) -> Result<JsValue, JsValue> {
        for key in ["audit", "table"] {
            element(container, key)?.set_text_content(None);
        }
        element(container, "status")?.set_text_content(Some("Sumando contadores de tráfico…"));
        element(container,"policy")?.set_text_content(Some(if self.mode=="closures"{
            "Se cuentan cierres con Raw distinto del sensor indicado. Se elige el primero por defecto. Sin identificador de equipo se separa por archivo y miembro. Una sesión sin cierre no cuenta. Contrasta los sensores sin sumarlos."
        }else{
            "Suma por registro. Puede incluir duplicados, acumulados intermedios y la misma comunicación en varios sensores. Para estimar sesiones, selecciona cierres únicos por sensor."
        }));
        to_js(&self.criteria())
    }

    pub fn render(&mut self, container: &Element, response: &JsValue) -> Result<(), JsValue> {
        let data = from_js(response)?;
        element(container, "status")?.set_text_content(Some(&status(&data)));
        let mut audits = String::new();
        for (i, info) in rows(&data["Audit"]).iter().take(2).enumerate() {
            if !info.is_null() {
                self.sensors[i] = text(&info["Sensor"]).into();
                audits.push_str(&audit(info, i, &self.context["sources"]));
            }
        }
        element(container, "audit")?.set_inner_html(&audits);
        element(container, "table")?.set_inner_html(&table(&data, self.mode == "closures"));
        Ok(())
    }

    pub fn coverage(&self, response: &JsValue) -> Result<String, JsValue> {
        let mut html = String::from(
            "<small>Con los demás filtros actuales. «Sin fase reconocida» incluye tipos sin soporte y eventos ajenos a sesiones.</small>",
        );
        let phase = text(&self.context["filter"]["Session"]);
        for (id, counts) in entries(&from_js(response)?) {
            html.push_str(&format!(
                "<p><strong>{}</strong>",
                escape(&source(&self.context["sources"], id))
            ));
            for (key, label) in entries(&self.context["phases"]) {
                html.push_str(&format!(
                    " · {} {}",
                    escape(text(label)),
                    number(count(&counts[key]))
                ));
            }
            if !phase.is_empty() {
                let total = entries(counts).map(|(_, n)| count(n)).sum::<u64>();
                html.push_str(&format!(
                    " · {} excluidos",
                    number(total.saturating_sub(count(&counts[phase])))
                ));
            }
            html.push_str("</p>");
        }
        Ok(html)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_sums_and_escaped_output() {
        let data = json!({
            "A":{"Measured":2,"Events":3,"Bytes":"18446744073709551617"},
            "B":{"Measured":1,"Events":2,"Bytes":"18446744073709551616"},
            "Pairs":[{"Source":"<unsafe>","Destination":"::1","ABytes":"18446744073709551617","BBytes":"18446744073709551616","AEvents":2,"BEvents":1}],
            "TotalPairs":1
        });
        assert!(status(&data).contains("18.446.744.073.709.551.617 bytes"));
        assert!(status(&data).ends_with("B − A · -1 bytes"));
        let html = table(&data, true);
        assert!(html.contains("&lt;unsafe&gt;"));
        assert!(html.contains("<td>-1</td><td>2 / 1</td>"));
        assert_eq!(number(1350), "1350");
        assert_eq!(amount(0, 0, 0, false), "<td>—</td>");
        assert!(amount(1, 0, 0, false).contains("</meter>0</td>"));
    }

    #[test]
    fn pinned_sensor_survives_filter_changes() {
        let mut v = TrafficView::new();
        v.mount_context(json!({"filter":{"Session":"end"},"phases":{"end":"Cierre"}}));
        v.sensors[0] = "Cisco".into();
        v.set_pin(true);
        v.mount_context(json!({"filter":{"Text":"lab"}}));
        assert_eq!(v.criteria()["Traffic"]["A"]["Session"], "end");
        assert_eq!(v.criteria()["Traffic"]["B"]["Text"], "lab");
        assert_eq!(v.sensors, ["Cisco", ""]);
        v.sensors[1] = "PAN".into();
        v.set_pin(false);
        assert_eq!(v.sensors, ["PAN", ""]);
        assert!(v.criteria()["Traffic"]["B"].is_null());
        assert_eq!(v.criteria()["Traffic"]["A"]["Text"], "lab");
    }

    #[test]
    fn closure_source_labels_and_pagination() {
        let sources = json!({"abcdefghijklmnopqrstuvwxyz":"lab <source>"});
        let sensor = "Cisco · abcdefghijklmnopqrstuvwxyz / edge.log";
        let info =
            json!({"Sensor":sensor,"Sensors":{sensor:53},"Skip":50,"Duplicates":109,"Excluded":[]});
        let html = audit(&info, 1, &sources);
        assert!(html.contains("Cisco · lab &lt;source&gt; / edge.log (53)"));
        assert!(html.contains("data-next=\"1\""));
        assert!(html.contains("data-previous=\"1\""));
    }
}
