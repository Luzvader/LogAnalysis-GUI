use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{Path, Query, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use loganalysis::{analysis, db, query};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    env,
    io::{self, Seek},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{sync::mpsc, task::spawn_blocking};
use tokio_stream::{StreamExt, wrappers::ReceiverStream};
use tokio_util::io::{ReaderStream, StreamReader, SyncIoBridge};

struct App {
    root: PathBuf,
    secret: String,
    remote: bool,
    ingests: Mutex<HashMap<String, Value>>,
}
impl App {
    fn progress(&self) -> Value {
        Value::Array(
            self.ingests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect(),
        )
    }
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Args {
    id: String,
    name: String,
    job: String,
}

pub fn router(root: PathBuf, secret: String, remote: bool) -> Router {
    let app = Arc::new(App {
        root,
        secret,
        remote,
        ingests: Mutex::default(),
    });
    Router::new()
        .route("/api/{op}", post(api))
        .fallback(assets)
        .layer(middleware::from_fn(headers))
        .with_state(app)
}

async fn headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    for (k, v) in [
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'",
        ),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("cache-control", "no-store"),
    ] {
        res.headers_mut()
            .insert(k, header::HeaderValue::from_static(v));
    }
    res
}

async fn assets(req: Request) -> Response {
    if !matches!(req.method().as_str(), "GET" | "HEAD") {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    const JS: &str = "text/javascript; charset=utf-8";
    const CSS: &str = "text/css; charset=utf-8";
    let (mime, bytes): (&str, &'static [u8]) = match req.uri().path() {
        "/" | "/index.html" => (
            "text/html; charset=utf-8",
            include_bytes!("../web/index.html"),
        ),
        "/style.css" => (CSS, include_bytes!("../web/style.css")),
        "/traffic.css" => (CSS, include_bytes!("../web/traffic.css")),
        "/assistant.css" => (CSS, include_bytes!("../web/assistant.css")),
        "/mark.svg" => ("image/svg+xml", include_bytes!("../web/mark.svg")),
        "/boot.js" => (JS, include_bytes!("../web/boot.js")),
        "/client.js" => (JS, include_bytes!(concat!(env!("OUT_DIR"), "/client.js"))),
        "/client_bg.wasm" => (
            "application/wasm",
            include_bytes!(concat!(env!("OUT_DIR"), "/client_bg.wasm")),
        ),
        "/ui.js" => (
            JS,
            concat!(
                "'use strict';\n",
                include_str!("../web/queries.js"),
                "\n;\n",
                include_str!("../web/traffic.js"),
                "\n;\n",
                include_str!("../web/app.js")
            )
            .as_bytes(),
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, mime)], bytes).into_response()
}

fn error(e: impl std::fmt::Display) -> Response {
    (StatusCode::BAD_REQUEST, e.to_string()).into_response()
}

async fn api(
    State(app): State<Arc<App>>,
    Path(op): Path<String>,
    Query(args): Query<Args>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let form = matches!(op.as_str(), "selection" | "export");
    let mut fields = HashMap::<String, String>::new();
    let mut body = Some(body);
    let key = if form {
        let limit = if op == "export" { 4096 } else { 3 << 20 };
        let Ok(bytes) = to_bytes(body.take().unwrap(), limit).await else {
            return error("formulario inválido");
        };
        let Ok(parsed) = serde_urlencoded::from_bytes(&bytes) else {
            return error("formulario inválido");
        };
        fields = parsed;
        fields.remove("key").unwrap_or_default()
    } else {
        parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default()
            .to_owned()
    };
    if app.secret.is_empty() || !bool::from(key.as_bytes().ct_eq(app.secret.as_bytes())) {
        return (StatusCode::UNAUTHORIZED, "clave de acceso incorrecta").into_response();
    }
    let input = if form {
        Value::Null
    } else if matches!(op.as_str(), "add" | "import") {
        let stream = body
            .take()
            .unwrap()
            .into_data_stream()
            .map(|b| b.map_err(io::Error::other));
        let mut reader = SyncIoBridge::new(StreamReader::new(stream));
        let (rx, cancel) = tokio::sync::oneshot::channel::<()>();
        let task = spawn_blocking(move || ingest(&app, &op, &args, &mut reader, &rx)).await;
        drop(cancel);
        return completed(task);
    } else {
        let Ok(bytes) = to_bytes(body.take().unwrap(), 3 << 20).await else {
            return error("solicitud demasiado grande");
        };
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(input) if input.is_object() => input,
            _ => return error("JSON no válido"),
        }
    };
    if op == "results" {
        return results(app, args.id, input);
    }
    if op == "run" {
        let (sender, cancel) = tokio::sync::oneshot::channel::<()>();
        let task = spawn_blocking(move || {
            let result = analysis::run(&app.root, &args.id, &input, || sender.is_closed())?;
            Ok(Json(result).into_response())
        })
        .await;
        drop(cancel);
        return completed(task);
    }
    completed(spawn_blocking(move || dispatch(&app, &op, &args.id, &input, &fields)).await)
}

fn completed(task: Result<Result<Response>, tokio::task::JoinError>) -> Response {
    match task {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => error(e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "operación interrumpida").into_response(),
    }
}

fn ingest(
    app: &App,
    op: &str,
    args: &Args,
    reader: &mut dyn io::Read,
    rx: &tokio::sync::oneshot::Sender<()>,
) -> Result<Response> {
    let id = if op == "add" {
        args.id.clone()
    } else {
        format!("zip-{}", args.job)
    };
    let job = db::new_id();
    let mut report = |rows: i64| -> Result<()> {
        ensure!(!rx.is_closed(), "ingesta cancelada");
        let value =
            json!({"Rows":rows,"ID":id,"Name":args.name,"Updated":chrono::Utc::now().to_rfc3339()});
        app.ingests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(job.clone(), value);
        Ok(())
    };
    report(0)?;
    let result = (|| -> Result<Value> {
        if op == "import" {
            return Ok(json!(db::import(&app.root, reader, &mut report)?));
        }
        let mut db = db::open(&app.root, &id)?;
        let source = db::add(
            &app.root.join(&id),
            &mut db,
            &args.name,
            reader,
            None,
            &mut report,
        )?;
        if analysis::handle("sources-changed", &app.root, &id, &Value::Null, app.remote).is_err() {
            eprintln!("No se han actualizado los filtros rápidos de la nueva fuente.");
        }
        Ok(source)
    })();
    app.ingests
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&job);
    Ok(Json(result?).into_response())
}

fn results(app: Arc<App>, id: String, input: Value) -> Response {
    let (sender, receiver) = mpsc::channel::<io::Result<Bytes>>(2);
    spawn_blocking(move || {
        let send = |update: Value| -> Result<()> {
            let mut line = serde_json::to_vec(&update)?;
            line.push(b'\n');
            sender
                .blocking_send(Ok(line.into()))
                .map_err(|_| anyhow::anyhow!("consulta cancelada"))
        };
        let mut last = Instant::now();
        let mut sent = 0;
        let result = (|| -> Result<Value> {
            let mut db = db::open(&app.root, &id)?;
            db::ensure_timeline(&mut db)?;
            query::search_progress(&db, &input["Query"], &mut |pos, rows| {
                ensure!(!sender.is_closed(), "consulta cancelada");
                if last.elapsed() >= Duration::from_millis(350) || (sent == 0 && !rows.is_empty()) {
                    send(
                        json!({"Position":pos,"Rows":&rows[sent..],"Done":false,"More":false,"Error":""}),
                    )?;
                    sent = rows.len();
                    last = Instant::now();
                }
                Ok(())
            })
        })();
        let end = match result {
            Ok(page) => {
                json!({"Done":true,"More":page["More"],"Rows":&page["Rows"].as_array().map(Vec::as_slice).unwrap_or_default()[sent..],"Error":""})
            }
            Err(e) => json!({"Done":true,"Error":e.to_string()}),
        };
        let _ = send(end);
    });
    (
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        Body::from_stream(ReceiverStream::new(receiver)),
    )
        .into_response()
}

fn dispatch(
    app: &App,
    op: &str,
    id: &str,
    input: &Value,
    form: &HashMap<String, String>,
) -> Result<Response> {
    let root = &app.root;
    let q = &input["Query"];
    let result = match op {
        "library" => analysis::library(),
        "progress" => app.progress(),
        "list" => {
            json!({"Cases":db::list(root)?,"BlockActions":query::block_actions(),"Ingests":app.progress(),
            "Endpoint":analysis::interactive_endpoint(),"Model":env::var("LOGANALYSIS_AI_MODEL").unwrap_or_default(),
            "EndpointManaged":env::var("LOGANALYSIS_AI_ENDPOINT").is_ok_and(|v|!v.is_empty()),"Remote":app.remote,"QuickFilters":analysis::enabled()})
        }
        "new" => json!(db::create(
            root,
            input["Name"].as_str().unwrap_or_default()
        )?),
        "ai"
        | "ai-models"
        | "ai-settings"
        | "quick-filters"
        | "quick-filters-consent"
        | "quick-filters-retry"
        | "quick-filters-apply" => analysis::handle(op, root, id, input, app.remote)?,
        _ => {
            let mut db = db::open(root, id)?;
            if matches!(
                op,
                "info"
                    | "summary"
                    | "search"
                    | "coverage"
                    | "traffic"
                    | "sessionCoverage"
                    | "selection"
            ) {
                db::ensure_timeline(&mut db)?;
            }
            match op {
                "info" => db::info(&db, id)?,
                "members" => db::members(&db, q["Filter"]["Source"].as_str().unwrap_or_default())?,
                "mark" => db::mark(&mut db, &input["Mark"])?,
                "save" => db::save(&mut db, input)?,
                "search" => query::search(&db, q)?,
                "summary" => query::summary(&db, q)?,
                "traffic" => query::traffic(&db, &input["Traffic"])?,
                "sessionCoverage" => query::session_coverage(&db, &q["Filter"])?,
                "coverage" => {
                    let mut groups = Vec::new();
                    if input["Library"] == true {
                        groups.push(String::from("raw"));
                        for rule in analysis::library()
                            .as_array()
                            .context("biblioteca inválida")?
                        {
                            if let Some(fields) = rule["Fields"].as_array() {
                                groups.extend(
                                    fields.iter().filter_map(|f| f.as_str().map(str::to_owned)),
                                );
                            }
                        }
                    }
                    query::coverage(&db, &q["Filter"], &groups)?
                }
                "export" | "selection" => {
                    let name: String = db.query_row("SELECT name FROM info", [], |r| r.get(0))?;
                    let prefix: String = name
                        .chars()
                        .take(48)
                        .map(|c| {
                            if c.is_alphanumeric() || " -_·".contains(c) {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let out = tempfile::tempfile_in(root)?;
                    let (mut file, suffix) = if op == "export" {
                        (db::export(&root.join(id), &db, id, out)?, "")
                    } else {
                        let f =
                            serde_json::from_str(form.get("filter").context("filtro ausente")?)?;
                        (db::selection(&db, &f, out)?, "seleccion-")
                    };
                    file.rewind()?;
                    let filename = percent_encoding::utf8_percent_encode(
                        &prefix,
                        percent_encoding::NON_ALPHANUMERIC,
                    );
                    let disposition =
                        format!("attachment; filename*=UTF-8''{filename}-{suffix}{id}.zip");
                    let body =
                        Body::from_stream(ReaderStream::new(tokio::fs::File::from_std(file)));
                    return Ok((
                        [
                            (header::CONTENT_TYPE, "application/zip"),
                            (header::CONTENT_DISPOSITION, &disposition),
                        ],
                        body,
                    )
                        .into_response());
                }
                _ => bail!("operación desconocida"),
            }
        }
    };
    Ok(Json(result).into_response())
}
