mod server;
use anyhow::{Context, Result, bail, ensure};
use axum_server::tls_rustls::RustlsConfig;
use std::{env, fs, net::TcpListener, path::PathBuf, process::Command, time::Duration};

fn browser(url: &str) {
    #[cfg(windows)]
    let mut cmd = {
        let mut cmd = Command::new("rundll32");
        cmd.arg("url.dll,FileProtocolHandler");
        cmd
    };
    #[cfg(target_os = "macos")]
    let mut cmd = Command::new("open");
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut cmd = {
        if env::var_os("DISPLAY").is_none() && env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        Command::new("xdg-open")
    };
    if !cmd.arg(url).status().is_ok_and(|s| s.success()) {
        eprintln!("Abre el enlace manualmente.");
    }
}

fn validate(remote: bool, token: &str, cert: bool, key: bool) -> Result<()> {
    ensure!(
        !remote || (token.len() >= 32 && cert && key),
        "En red se requieren -cert, -key y LOGANALYSIS_TOKEN de al menos 32 caracteres. También puedes usar un túnel SSH a localhost."
    );
    ensure!(cert == key, "Indica juntos -cert y -key");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut root = None;
    let mut listen = "127.0.0.1:8787".to_owned();
    let (mut cert, mut key, mut headless) = (None, None, false);
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        let (flag, inline) = text
            .split_once('=')
            .map_or((text.as_ref(), None), |(k, v)| (k, Some(v)));
        let mut next = || {
            inline
                .map(std::ffi::OsString::from)
                .or_else(|| args.next())
                .context("falta un valor")
        };
        match flag.trim_start_matches('-') {
            "data" => root = Some(PathBuf::from(next()?)),
            "listen" => {
                listen = next()?
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("dirección no válida"))?
            }
            "cert" => cert = Some(PathBuf::from(next()?)),
            "key" => key = Some(PathBuf::from(next()?)),
            "no-browser" => headless = inline.unwrap_or("true").parse()?,
            "help" | "h" => {
                println!(
                    "LogAnalysis [-data DIRECTORIO] [-listen 127.0.0.1:8787] [-no-browser] [-cert PEM -key PEM]"
                );
                return Ok(());
            }
            _ => bail!("opción no admitida {flag}"),
        }
    }
    let root = root
        .or_else(|| dirs::config_dir().map(|d| d.join("LogAnalysis").join("cases")))
        .context("indica -data")?;
    let tcp = TcpListener::bind(&listen)?;
    tcp.set_nonblocking(true)?;
    let address = tcp.local_addr()?;
    let remote = !address.ip().to_canonical().is_loopback();
    let mut secret = env::var("LOGANALYSIS_TOKEN").unwrap_or_default();
    validate(remote, &secret, cert.is_some(), key.is_some())?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&root)?;
    let tls = if let (Some(cert), Some(key)) = (cert, key) {
        Some(RustlsConfig::from_pem_file(cert, key).await?)
    } else {
        None
    };
    let scheme = if tls.is_some() { "https" } else { "http" };
    let mut url = format!("{scheme}://{address}/");
    if secret.is_empty() {
        secret = loganalysis::db::new_id();
        url.push('#');
        url.push_str(&secret);
    }
    println!(
        "LogAnalysis · acceso privado {url}\nCasos en {}\nCtrl+C para detener el servidor.",
        root.display()
    );
    if !headless && !remote {
        std::thread::spawn(move || browser(&url));
    }
    let app = server::router(root, secret, remote);
    let mut server = axum_server::from_tcp(tcp)?;
    server
        .http_builder()
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(32768);
    if let Some(tls) = tls {
        server
            .acceptor(axum_server::tls_rustls::RustlsAcceptor::new(tls))
            .serve(app.into_make_service())
            .await?;
    } else {
        server.serve(app.into_make_service()).await?;
    }
    Ok(())
}

#[test]
fn remote_requires_both_tls_and_token() {
    assert!(validate(false, "", false, false).is_ok());
    assert!(validate(true, &"x".repeat(31), true, true).is_err());
    assert!(validate(true, &"x".repeat(32), false, false).is_err());
    assert!(validate(true, &"x".repeat(32), true, true).is_ok());
    assert!(validate(false, "", true, false).is_err());
}
