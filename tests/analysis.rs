//! Run the real server against a loopback-only fake provider. The child has its own settings.
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    http::HeaderMap,
    routing::{get, post},
};
use reqwest::Client;
use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::mpsc,
    time::{sleep, timeout},
};

#[tokio::test]
async fn provider_consent_and_local_review() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!(
        "http://localhost:{}/v1/chat/completions",
        listener.local_addr()?.port()
    );
    let (tx, mut requests) = mpsc::unbounded_channel();
    let service=Router::new()
        .route("/v1/models",get(|headers:HeaderMap| async move{
            assert!(headers.get("authorization").is_none());
            Json(json!({"data":[{"id":"a"},{"id":"z"},{"id":"a"},{"id":""}]}))
        }))
        .route("/api/ps",get(||async{Json(json!({"models":[{"name":"z"}]}))}))
        .route("/v1/chat/completions",post(move|headers:HeaderMap,body:String|{
            let tx=tx.clone();
            async move{
                let request:Value=serde_json::from_str(&body).unwrap();
                assert!(!body.contains("CANARY"));
                let response=if request["max_completion_tokens"]==640{
                    assert_eq!(headers["authorization"],"Bearer CANARY-provider");
                    let part:Value=serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();
                    assert!(part["total"]==4300 || part["total"]==4301);
                    assert_eq!(part["top_joint_services"][0]["max_record_bytes"],9000000);
                    if part["partition"]==1 {
                        assert_eq!(part["events"],4096);
                        json!({"suggestions":[]})
                    }else{
                        assert_eq!(part["events"],part["total"].as_u64().unwrap()-4096);
                        json!({"suggestions":[{"filters":{"action":"deny","dst_port":"4444"}},{"filters":{"raw":"anything"}}]})
                    }
                }else{
                    assert_eq!(headers["authorization"],"Bearer CANARY-interactive");
                    json!({"answer":"OK","view":{"filters":{"action":"deny"}}})
                };
                tx.send(body).unwrap();
                Json(json!({"choices":[{"message":{"content":response.to_string()}}],"usage":{"prompt_tokens":12,"completion_tokens":9}}))
            }
        }));
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });

    let root = tempfile::tempdir()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_LogAnalysis"))
        .args(["-no-browser", "-listen", "127.0.0.1:0", "-data"])
        .arg(root.path())
        .env("LOGANALYSIS_TOKEN", "test")
        .env("LOGANALYSIS_AI_ENDPOINT", &endpoint)
        .env("LOGANALYSIS_AI_MODEL", "synthetic")
        .env("LOGANALYSIS_AI_KEY", "CANARY-provider")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let banner = timeout(Duration::from_secs(10), lines.next_line())
        .await??
        .context("no banner")?;
    let base = banner
        .split_whitespace()
        .last()
        .context("missing local URL")?
        .trim_end_matches('/');
    ensure!(base.starts_with("http://127.0.0.1:"));
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()?;
    let post = |path: &str| {
        client
            .post(format!("{base}/api/{path}"))
            .bearer_auth("test")
    };
    let id = post("new")
        .json(&json!({"Name":"CANARY-case"}))
        .send()
        .await?
        .error_for_status()?
        .json::<String>()
        .await?;
    let call = |op: &str, payload: Value| {
        let req = post(&format!("{op}?id={id}")).json(&payload);
        async move {
            let reply = req.send().await?;
            let status = reply.status();
            let body = reply.text().await?;
            ensure!(status.is_success(), "HTTP {status} {body}");
            Ok::<Value, anyhow::Error>(serde_json::from_str(&body)?)
        }
    };
    let logs="devid=FGT logid=1 proto=6 action=accept dstport=443 bytes=9000000 srcip=192.0.2.1 msg=CANARY-raw\n".repeat(4297)
        +&"devid=FGT logid=2 proto=6 action=deny dstport=4444 msg=CANARY-raw\n".repeat(3);
    post(&format!("add?id={id}&name=CANARY.log"))
        .body(logs)
        .send()
        .await?
        .error_for_status()?;
    let models = call("ai-models", json!({"AI":{"endpoint":endpoint}})).await?;
    assert_eq!(
        models,
        json!([{"id":"z","loaded":true,"load_known":true},{"id":"a","load_known":true}])
    );
    assert!(
        call(
            "ai-settings",
            json!({"AI":{"endpoint":"http://127.0.0.1:2/chat/completions","model":"synthetic"}})
        )
        .await
        .is_err()
    );
    let mut request = json!({"AI":{"endpoint":endpoint,"model":"synthetic","explain":true,"omit_ips":true,"omit_history":true,"history":[{"question":"CANARY","answer":"CANARY"}]}});
    let preview = call("ai", request.clone()).await?;
    assert!(!preview.to_string().contains("192.0.2.1"));
    assert!(!preview.to_string().contains("CANARY"));
    assert!(requests.try_recv().is_err());
    request["AI"]["confirm"] = preview["digest"].clone();
    request["AI"]["key"] = json!("CANARY-interactive");
    request["AI"]["omit_ips"] = json!(false);
    assert!(call("ai", request.clone()).await.is_err());
    assert!(requests.try_recv().is_err());
    request["AI"]["omit_ips"] = json!(true);
    let response = call("ai", request).await?;
    assert_eq!(response["answer"], "OK");
    assert_eq!(response["inputtokens"], 12);
    assert!(response["view"].is_null());
    assert_eq!(requests.try_recv()?, preview["preview"]);
    let state = call("quick-filters", json!({})).await?;
    assert_eq!(state["Consent"], false);
    assert!(requests.try_recv().is_err());
    let consent = json!({"Quick":{"Scope":state["Scope"],"Consent":true}});
    call("quick-filters-consent", consent.clone()).await?;
    call("quick-filters-consent", consent).await?;
    let complete = timeout(Duration::from_secs(20), async {
        loop {
            let state = call("quick-filters", json!({})).await?;
            if state["Phase"] != "running" {
                break Ok::<Value, anyhow::Error>(state);
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await??;
    assert_eq!(complete["Phase"], "ready", "{complete}");
    assert_eq!(complete["Sent"], 2);
    assert_eq!(complete["Processed"], 4300);
    assert_eq!(requests.len(), 2);
    assert_eq!(complete["Review"]["Invalid"], 1);
    assert_eq!(complete["Review"]["LocalPeak"], true);
    assert_eq!(complete["Suggestions"][0]["LargestRecordBytes"], "9000000");
    let apply = json!({"Quick":{"Scope":complete["Scope"],"Version":complete["Version"],"Result":complete["Result"],"Index":1}});
    let accepted = call("quick-filters-apply", apply.clone()).await?;
    assert_eq!(accepted["Count"], 3);
    assert_eq!(
        accepted["Filters"],
        json!({"action":"deny","dst_port":"4444"})
    );
    // Adding a source renews the analysis, invalidating proposals from the previous snapshot.
    post(&format!("add?id={id}&name=next.log"))
        .body("devid=FGT logid=2 proto=6 action=deny dstport=4444\n")
        .send()
        .await?
        .error_for_status()?;
    assert!(call("quick-filters-apply", apply.clone()).await.is_err());
    let updated = call("quick-filters", json!({})).await?;
    assert_eq!(updated["Version"], 2);
    assert_eq!(updated["Total"], 4301);
    call(
        "quick-filters-consent",
        json!({"Quick":{"Scope":state["Scope"],"Consent":false}}),
    )
    .await?;
    assert!(call("quick-filters-apply", apply).await.is_err());
    let cancelled = call("quick-filters", json!({})).await?;
    assert_eq!(cancelled["Consent"], false);
    assert!(cancelled["Suggestions"].as_array().unwrap().is_empty());
    child.kill().await?;
    Ok(())
}
