//! Case picker, synthetic demo and ordered uploads. Files remain browser File
//! objects throughout so a large original never crosses the WASM heap.
use crate::{escape, file_size, from_js, request, to_js};
use js_sys::{Array, Date, Function, Number, Promise, Reflect, encode_uri_component};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{AbortSignal, Element, File, HtmlFormElement, HtmlInputElement};

type JsResult<T> = Result<T, JsValue>;

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn number(v: f64) -> String {
    Number::from(v).to_locale_string("es-ES").into()
}

fn actions(plus: &str, download: &str) -> String {
    format!(
        r#"<div class="actions"><button id="create" class="primary">{plus}Nuevo caso</button><button id="load">{download}Importar caso</button></div>"#
    )
}

#[wasm_bindgen]
pub fn welcome(plus: &str, download: &str, search: &str, next: &str) -> String {
    format!(
        r#"<section class="intake stack"><h1>Casos de investigación</h1><p>Crea un caso para reunir tus registros o abre una copia ZIP de LogAnalysis.</p>{}<button class="case-example" id="demo">{search}<span>Explorar registros de ejemplo<small>Datos sintéticos de firewall</small></span>{next}</button></section>"#,
        actions(plus, download)
    )
}

fn progress(items: &Value, id: &str) -> String {
    let Some(item) = items
        .as_array()
        .and_then(|list| list.iter().find(|x| text(&x["ID"]) == id))
    else {
        return String::new();
    };
    let rows = item["Rows"].as_f64().unwrap_or_default();
    let action = if rows > 0. { "Indexando" } else { "Cargando" };
    let updated = Date::new(&text(&item["Updated"]).into()).to_locale_time_string("default");
    format!(
        "{action} {} · {} eventos provisionales · {updated}",
        text(&item["Name"]),
        number(rows)
    )
}

#[wasm_bindgen]
pub fn case_picker(
    cases: &JsValue,
    ingests: &JsValue,
    plus: &str,
    download: &str,
    folder: &str,
) -> JsResult<String> {
    let mut html = actions(plus, download);
    html.push_str(r#"<div class="list">"#);
    let list = from_js(cases)?;
    let live = from_js(ingests)?;
    for item in list.as_array().into_iter().flatten() {
        let id = text(&item["ID"]);
        let mut label = progress(&live, id);
        if label.is_empty() {
            label = format!(
                "{} eventos",
                number(item["Total"].as_f64().unwrap_or_default())
            );
        }
        html.push_str(&format!(r#"<button data-id="{}">{folder}{}<span class="spacer"></span><small>{}</small></button>"#,escape(id),escape(text(&item["Name"])),escape(&label)));
    }
    html.push_str("</div><small>Ctrl + clic o ⌘ + clic abre el caso en otra pestaña.</small>");
    Ok(html)
}

#[wasm_bindgen]
pub fn case_form() -> String {
    r#"<form id="new" class="stack"><label>Nombre del caso<input id="name" required maxlength="120" placeholder="Ej. Perímetro · Sede norte" autofocus></label><button class="primary">Crear caso</button></form>"#.into()
}

#[wasm_bindgen]
pub async fn new_case(key: String, name: Option<String>) -> JsResult<JsValue> {
    let name = name.unwrap_or_else(|| "Laboratorio · Datos sintéticos".into());
    let id = request(
        "new".into(),
        String::new(),
        key,
        to_js(&json!({"Name":name}))?,
        None,
    )
    .await?;
    let id = id
        .as_string()
        .ok_or_else(|| js_sys::Error::new("No se recibió el identificador de caso"))?;
    to_js(&json!({"ID":id,"Name":name}))
}

#[wasm_bindgen]
pub fn demo_records() -> String {
    let mut lines = Vec::new();
    for minute in 0..96 {
        let i = minute as f64;
        let n = (2.0
            + 8.0 * (i / 9.).sin().powi(2)
            + 11.0 * (i / 6.).cos().powi(4)
            + 44.0 * (-(i - 61.).powi(2) / 13.).exp())
        .floor() as usize;
        for j in 0..n {
            let sec = minute * 60 + j * 2;
            let ip = ((minute * 5 + j * 7) % 29) + 1;
            let deny = if (57..66).contains(&minute) {
                j % 4 != 0
            } else {
                (minute + j) % 5 == 0
            };
            let action = if deny { "deny" } else { "accept" };
            let policy = if deny { 0 } else { 12 };
            let port = [443, 53, 80, 22][(minute + j) % 4];
            let proto = if port == 53 { 17 } else { 6 };
            let url = if lines.len() == 4 {
                r#" url="stratum+tcp://pool.example.invalid:443""#
            } else {
                ""
            };
            lines.push(format!(r#"date=2026-11-16 time={:02}:{:02}:{:02} devname="FW-LAB" devid=FGT100D logid="0000000013" type="traffic" subtype="forward" action={action} srcip=192.0.2.{ip} srcport={} dstip=203.0.113.{} dstport={port} proto={proto} policyid={policy} sentbyte={}{url}"#,8+sec/3600,sec/60%60,sec%60,41000+minute*8+j,j%9+1,ip*184));
        }
    }
    lines.join("\n")
}

#[wasm_bindgen]
pub fn watch_progress(status: &Element, items: &JsValue, id: &str) -> JsResult<String> {
    let label = progress(&from_js(items)?, id);
    if !label.is_empty() {
        status.set_attribute("data-live", id)?;
        status.remove_attribute("hidden")?;
        status.set_text_content(Some(&label));
        return Ok("poll".into());
    }
    if let Some(previous) = status.get_attribute("data-live") {
        status.remove_attribute("data-live")?;
        status.set_attribute("hidden", "")?;
        if previous == id {
            return Ok("complete".into());
        }
    }
    Ok(String::new())
}

#[wasm_bindgen]
pub fn upload_progress(node: &Element, label: &str, id: &str, items: &JsValue) -> JsResult<()> {
    let detail = if items.is_undefined() {
        "Sin actualización de progreso".into()
    } else {
        progress(&from_js(items)?, id)
    };
    if !detail.is_empty() {
        node.set_text_content(Some(&format!("{label} · {detail}")));
    }
    Ok(())
}

#[wasm_bindgen]
pub struct UploadBatch {
    files: Vec<File>,
    results: Vec<String>,
    restore: bool,
    id: String,
    destination: String,
    saved: usize,
}

fn entry(name: &str, result: &str) -> String {
    format!("<li>{} · {}</li>", escape(name), escape(result))
}

#[wasm_bindgen]
impl UploadBatch {
    #[wasm_bindgen(constructor)]
    pub fn new(files: &Array, restore: bool, id: String, name: String) -> JsResult<Self> {
        let files = files
            .iter()
            .map(|f| f.dyn_into::<File>())
            .collect::<JsResult<Vec<_>>>()?;
        let results = vec!["No procesado".into(); files.len()];
        let destination = if restore { "Caso nuevo".into() } else { name };
        Ok(Self {
            files,
            results,
            restore,
            id,
            destination,
            saved: 0,
        })
    }

    pub fn review(&self) -> JsResult<JsValue> {
        let total: f64 = self.files.iter().map(|f| f.size()).sum();
        let title = if self.restore {
            "Caso nuevo desde ZIP"
        } else {
            &self.destination
        };
        let items = self
            .files
            .iter()
            .map(|file| entry(&file.name(), &format!("{} B", number(file.size()))))
            .collect::<String>();
        let html = format!(
            r#"<p>El navegador entregó <strong>{} archivo(s)</strong> · {}. Comprueba que estén todos antes de continuar.</p>
            <ol class="batch">{items}</ol><button id="confirmFiles" class="primary">Confirmar carga</button>"#,
            self.files.len(),
            file_size(total)
        );
        to_js(&json!([format!("Revisar carga · {title}"), html]))
    }

    pub fn start(&self, status: &Element) -> JsResult<()> {
        status.remove_attribute("data-live")?;
        status.remove_attribute("hidden")?;
        status.set_inner_html(r#"<div class="row"><span id="batchLabel" class="spacer"></span><button id="cancelBatch">Cancelar carga</button></div><progress id="batchProgress"></progress>"#);
        Ok(())
    }

    pub async fn send(&mut self, signal: AbortSignal, job: String, send: Function) -> JsResult<()> {
        let (endpoint, progress_id) = if self.restore {
            (
                format!("/api/import?job={}", encode_uri_component(&job)),
                format!("zip-{job}"),
            )
        } else {
            (
                format!("/api/add?id={}", encode_uri_component(&self.id)),
                self.id.clone(),
            )
        };
        for (i, file) in self.files.iter().enumerate() {
            if signal.aborted() {
                break;
            }
            let label = format!(
                "{} · {} de {} · {}",
                self.destination,
                i + 1,
                self.files.len(),
                file.name()
            );
            let url = format!("{endpoint}&name={}", encode_uri_component(&file.name()));
            let response = send.call4(
                &JsValue::UNDEFINED,
                file.as_ref(),
                &url.into(),
                &label.into(),
                &JsValue::from_str(&progress_id),
            )?;
            let result = JsFuture::from(Promise::resolve(&response)).await;
            self.results[i] = match result {
                Ok(data) if self.restore => {
                    if let Some(id) = data.as_string().filter(|v| !v.is_empty()) {
                        self.id = id;
                        self.saved += 1;
                        "Importado. Reglas sin ejecutar.".into()
                    } else {
                        "Respuesta incompleta. Revisa Fuentes.".into()
                    }
                }
                Ok(data) => {
                    if let Some(count) = Reflect::get(&data, &"Count".into())
                        .ok()
                        .and_then(|v| v.as_f64())
                    {
                        self.saved += 1;
                        format!("{} eventos", number(count))
                    } else {
                        "Respuesta incompleta. Revisa Fuentes.".into()
                    }
                }
                Err(_) if signal.aborted() => "Cancelado. Comprueba Fuentes.".into(),
                Err(error) => {
                    let why = Reflect::get(&error, &"message".into())
                        .ok()
                        .and_then(|v| v.as_string())
                        .unwrap_or_else(|| "Se interrumpió la transferencia".into());
                    format!("Error · {why}")
                }
            };
        }
        Ok(())
    }

    pub fn finish(&self, status: &Element, report: bool, close: &str) -> JsResult<JsValue> {
        let done = self.saved == self.files.len();
        if done && !report {
            status.set_attribute("hidden", "")?;
        }
        status.set_inner_html(&format!(r#"<div class="actions"><strong>{} · {} de {} incorporados</strong><button id="batchDetails">Resumen de carga</button><button id="closeBatch" aria-label="Cerrar resumen">{close}</button></div>"#,escape(&self.destination),self.saved,self.files.len()));
        let mut html = String::from(r#"<ol class="batch">"#);
        for (file, result) in self.files.iter().zip(&self.results) {
            html.push_str(&entry(&file.name(), result));
        }
        html.push_str("</ol>");
        to_js(
            &json!({"id":self.id,"complete":done,"details":[format!("Resumen · {}",self.destination),html]}),
        )
    }
}

#[wasm_bindgen]
pub fn export_case(id: &str, key: &str) -> JsResult<()> {
    let document = web_sys::window()
        .and_then(|w| w.document())
        .ok_or("sin documento")?;
    let form: HtmlFormElement = document.create_element("form")?.dyn_into()?;
    form.set_method("POST");
    form.set_action(&format!("/api/export?id={}", encode_uri_component(id)));
    let field: HtmlInputElement = document.create_element("input")?.dyn_into()?;
    field.set_name("key");
    field.set_type("hidden");
    field.set_value(key);
    form.append_child(&field)?;
    document
        .body()
        .ok_or("sin cuerpo HTML")?
        .append_child(&form)?;
    let submitted = form.submit();
    form.remove();
    submitted
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn demo_matches_lab_distribution() {
        let raw = demo_records();
        let lines: Vec<_> = raw.lines().collect();
        assert_eq!(lines.len(), 1208);
        assert!(lines[0].starts_with("date=2026-11-16 time=08:00:00"));
        assert!(lines[4].ends_with(r#"url="stratum+tcp://pool.example.invalid:443""#));
        assert!(
            lines
                .last()
                .unwrap()
                .starts_with("date=2026-11-16 time=09:35:")
        );
    }
    #[test]
    fn batch_escapes_paths_and_errors() {
        assert_eq!(
            entry("a<&b", "<b>error"),
            "<li>a&lt;&amp;b · &lt;b&gt;error</li>"
        );
    }
}
