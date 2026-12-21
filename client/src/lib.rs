use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{AbortSignal, RequestInit, Response};

#[wasm_bindgen]
pub fn access() -> Result<String, JsValue> {
    let win = web_sys::window().ok_or("ventana no disponible")?;
    let loc = win.location();
    let hash = loc.hash()?;
    win.history()?.replace_state_with_url(
        &JsValue::NULL,
        "",
        Some(&(loc.pathname()? + &loc.search()?)),
    )?;
    if let Some(key) = hash.strip_prefix('#')
        && !key.is_empty()
    {
        return Ok(key.to_owned());
    }
    Ok(win
        .session_storage()?
        .and_then(|store| store.get_item("access").ok().flatten())
        .unwrap_or_default())
}

#[wasm_bindgen]
pub async fn request(
    op: String,
    id: String,
    key: String,
    body: JsValue,
    signal: Option<AbortSignal>,
) -> Result<JsValue, JsValue> {
    let win = web_sys::window().ok_or("ventana no disponible")?;
    let opts = RequestInit::new();
    opts.set_method("POST");
    opts.set_signal(signal.as_ref());
    opts.set_body(&js_sys::JSON::stringify(&body)?.into());
    let headers = web_sys::Headers::new()?;
    headers.set("Authorization", &format!("Bearer {key}"))?;
    opts.set_headers(&headers);
    let url = format!(
        "/api/{}?id={}",
        js_sys::encode_uri_component(&op),
        js_sys::encode_uri_component(&id)
    );
    let res: Response = JsFuture::from(win.fetch_with_str_and_init(&url, &opts))
        .await?
        .dyn_into()?;
    if !res.ok() {
        let text = JsFuture::from(res.text()?)
            .await?
            .as_string()
            .unwrap_or_default();
        return Err(js_sys::Error::new(text.trim()).into());
    }
    if op == "results" {
        return Ok(res.into());
    }
    JsFuture::from(res.json()?).await
}

#[wasm_bindgen]
pub fn escape(text: &str) -> String {
    let mut html = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => html.push_str("&amp;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            '"' => html.push_str("&quot;"),
            '\'' => html.push_str("&#39;"),
            _ => html.push(c),
        }
    }
    html
}

#[wasm_bindgen]
pub fn file_size(bytes: f64) -> String {
    if bytes < 1024. {
        format!("{bytes} B")
    } else if bytes < 1048576. {
        format!("{:.1} KiB", bytes / 1024.)
    } else if bytes < 1073741824. {
        format!("{:.1} MiB", bytes / 1048576.)
    } else {
        format!("{:.2} GiB", bytes / 1073741824.)
    }
}

#[test]
fn text_and_units() {
    assert_eq!(escape("<a&\"'>"), "&lt;a&amp;&quot;&#39;&gt;");
    assert_eq!(file_size(1048576.), "1.0 MiB");
}

pub fn from_js(value: &JsValue) -> Result<serde_json::Value, JsValue> {
    if value.is_undefined() {
        return Ok(serde_json::Value::Null);
    }
    let text = js_sys::JSON::stringify(value)?
        .as_string()
        .ok_or("datos no válidos")?;
    serde_json::from_str(&text).map_err(|e| js_sys::Error::new(&e.to_string()).into())
}

pub fn to_js(value: &serde_json::Value) -> Result<JsValue, JsValue> {
    js_sys::JSON::parse(&value.to_string())
}
mod assistant;
mod explorer;
mod ingest;
mod queries;
mod shell;
mod traffic;
