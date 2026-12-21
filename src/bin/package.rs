use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use loganalysis::rtk;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Cursor, Read, Seek, Write},
    path::Path,
    process::Command,
    time::Duration,
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

fn target() -> Result<(&'static str, &'static str)> {
    match (env::consts::OS, env::consts::ARCH) {
        ("windows", "x86_64") => Ok(("windows-amd64", "x86_64-pc-windows-msvc")),
        ("linux", "x86_64") => Ok(("linux-amd64", "x86_64-unknown-linux-gnu")),
        ("linux", "aarch64") => Ok(("linux-arm64", "aarch64-unknown-linux-gnu")),
        ("macos", "x86_64") => Ok(("darwin-amd64", "x86_64-apple-darwin")),
        ("macos", "aarch64") => Ok(("darwin-arm64", "aarch64-apple-darwin")),
        _ => anyhow::bail!("destino no admitido"),
    }
}

fn licenses(host: &str) -> Result<Vec<u8>> {
    let mut list = BTreeMap::new();
    for (manifest, platform) in [
        ("Cargo.toml", host),
        ("client/Cargo.toml", "wasm32-unknown-unknown"),
    ] {
        let meta = Command::new("cargo")
            .args([
                "metadata",
                "--format-version=1",
                "--locked",
                "--manifest-path",
                manifest,
                "--filter-platform",
                platform,
            ])
            .output()?;
        ensure!(
            meta.status.success(),
            "cargo metadata falló. {}",
            String::from_utf8_lossy(&meta.stderr)
        );
        let data: Value = serde_json::from_slice(&meta.stdout)?;
        for item in data["packages"].as_array().context("faltan dependencias")? {
            if item["source"].is_null() {
                continue;
            }
            let key = format!(
                "{} {}",
                item["name"].as_str().context("nombre")?,
                item["version"].as_str().context("versión")?
            );
            let dir = Path::new(
                item["manifest_path"]
                    .as_str()
                    .context("ruta de dependencia")?,
            )
            .parent()
            .context("ruta")?;
            list.insert(
                key,
                (
                    dir.to_path_buf(),
                    item["license"].as_str().unwrap_or_default().to_owned(),
                ),
            );
        }
    }
    let mut out = Vec::new();
    for (name, (dir, spdx)) in list {
        writeln!(&mut out, "{name} · {spdx}")?;
        let mut files = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let file = entry.file_name().to_string_lossy().to_ascii_uppercase();
            if entry.file_type()?.is_file()
                && ["LICENCE", "LICENSE", "COPYING", "NOTICE"]
                    .iter()
                    .any(|prefix| file.starts_with(prefix))
            {
                files.push(entry.path());
            }
        }
        files.sort();
        ensure!(
            !files.is_empty() || !spdx.is_empty(),
            "sin licencia de {name}"
        );
        for path in files {
            out.extend(fs::read(path)?);
            out.push(b'\n');
        }
        out.push(b'\n');
    }
    Ok(out)
}

fn bundled_rtk(release: &rtk::Release) -> Result<(Vec<u8>, Vec<u8>)> {
    let url = format!(
        "https://github.com/rtk-ai/rtk/releases/download/v1.4.0/rtk-oss-{}",
        release.asset
    );
    let response = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?
        .get(url)
        .send()?
        .error_for_status()?;
    let mut data = Vec::new();
    response.take(32 << 20).read_to_end(&mut data)?;
    ensure!(
        format!("{:x}", Sha256::digest(&data)) == release.archive_sha,
        "SHA-256 del archivo RTK incorrecto"
    );
    let mut exe = Vec::new();
    let mut license = Vec::new();
    if release.asset.ends_with(".zip") {
        let mut zip = ZipArchive::new(Cursor::new(data))?;
        zip.by_name("rtk.exe")?.read_to_end(&mut exe)?;
        zip.by_name("LICENSE")?.read_to_end(&mut license)?;
    } else {
        let mut archive = tar::Archive::new(GzDecoder::new(data.as_slice()));
        for item in archive.entries()? {
            let mut item = item?;
            if !item.header().entry_type().is_file() {
                continue;
            }
            match item.path()?.as_ref().to_str() {
                Some("rtk") => {
                    item.read_to_end(&mut exe)?;
                }
                Some("LICENSE") => {
                    item.read_to_end(&mut license)?;
                }
                _ => {}
            }
        }
    }
    ensure!(
        !license.is_empty() && format!("{:x}", Sha256::digest(&exe)) == release.binary_sha,
        "RTK no coincide o falta la licencia"
    );
    Ok((exe, license))
}

fn build_app() -> Result<Vec<u8>> {
    let output = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "--release",
            "--bin",
            "LogAnalysis",
            "--message-format=json-render-diagnostics",
        ])
        .stderr(std::process::Stdio::inherit())
        .output()?;
    ensure!(output.status.success(), "falló la compilación");
    for line in output
        .stdout
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
    {
        let item: Value = serde_json::from_slice(line)?;
        if item["reason"] == "compiler-artifact" && item["target"]["name"] == "LogAnalysis" {
            return Ok(fs::read(
                item["executable"]
                    .as_str()
                    .context("falta la ruta de LogAnalysis")?,
            )?);
        }
    }
    anyhow::bail!("Cargo no generó el ejecutable")
}

fn add_resources(root: &Path, files: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    for dir in ["docs", "CTFs"] {
        ensure!(
            fs::symlink_metadata(root.join(dir))?.is_dir(),
            "directorio no válido {dir}"
        );
    }
    for name in ["LICENSE", "README.md", "docs/INSTALACION.md"] {
        let path = root.join(name);
        ensure!(
            fs::symlink_metadata(&path)?.is_file(),
            "archivo no regular {name}"
        );
        files.insert(name.into(), fs::read(path)?);
    }
    let mut pending = vec![root.join("CTFs")];
    while let Some(dir) = pending.pop() {
        for item in fs::read_dir(dir)? {
            let item = item?;
            let kind = item.file_type()?;
            let path = item.path();
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() {
                let name = path
                    .strip_prefix(root)?
                    .to_str()
                    .context("ruta de CTF no válida")?;
                ensure!(cfg!(windows) || !name.contains('\\'), "ruta de CTF ambigua");
                files.insert(name.replace('\\', "/"), fs::read(path)?);
            }
        }
    }
    ensure!(
        files.contains_key("CTFs/README.md"),
        "falta el catálogo CTF"
    );
    Ok(())
}

fn main() -> Result<()> {
    let (label, host) = target()?;
    let rtk =
        rtk::release(env::consts::OS, env::consts::ARCH).context("sin RTK para el destino")?;
    let bin = format!("LogAnalysis{}", env::consts::EXE_SUFFIX);
    let helper = format!("rtk{}", env::consts::EXE_SUFFIX);
    let mut files = BTreeMap::new();
    add_resources(Path::new("."), &mut files)?;
    files.insert(bin.clone(), build_app()?);
    let (exe, license) = bundled_rtk(&rtk)?;
    files.insert(helper.clone(), exe);
    files.insert("LICENSE-RTK".into(), license);
    files.insert("LICENSE-DEPENDENCIES.txt".into(), licenses(host)?);
    files.insert(
        "LICENSE-RULES.txt".into(),
        fs::read("internal/localrules/public/yara/LICENSE")?,
    );
    let dir = Path::new("dist/rust");
    fs::create_dir_all(dir)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    let mut zip = ZipWriter::new(temp.as_file_mut());
    for (name, bytes) in files {
        let mode = if name == bin || name == helper {
            0o755
        } else {
            0o644
        };
        zip.start_file(name, SimpleFileOptions::default().unix_permissions(mode))?;
        zip.write_all(&bytes)?;
    }
    zip.finish()?;
    temp.rewind()?;
    let mut digest = Sha256::new();
    io::copy(&mut temp, &mut digest)?;
    let name = format!("LogAnalysis-{label}.zip");
    temp.persist(dir.join(&name))?;
    let checksum = format!("{:x}  {name}\n", digest.finalize());
    fs::write(dir.join(format!("{name}.sha256")), &checksum)?;
    print!("{checksum}");
    Ok(())
}

#[test]
fn nested_challenges_and_regular_files_only() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fs::create_dir(root.join("docs"))?;
    fs::create_dir_all(root.join("CTFs/lab"))?;
    for name in [
        "LICENSE",
        "README.md",
        "docs/INSTALACION.md",
        "CTFs/README.md",
        "CTFs/lab/test.txt",
    ] {
        fs::write(root.join(name), name)?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("docs"), root.join("CTFs/link"))?;
    let mut files = BTreeMap::new();
    add_resources(root, &mut files)?;
    assert_eq!(files.len(), 5);
    assert_eq!(files["CTFs/lab/test.txt"], b"CTFs/lab/test.txt");
    fs::remove_file(root.join("docs/INSTALACION.md"))?;
    fs::create_dir(root.join("docs/INSTALACION.md"))?;
    assert!(add_resources(root, &mut files).is_err());
    Ok(())
}

#[test]
fn targets_match_rtk() {
    let (name, triple) = target().unwrap();
    let release = rtk::release(env::consts::OS, env::consts::ARCH).unwrap();
    assert!(release.asset.starts_with(triple.split('-').next().unwrap()));
    assert_eq!(name.starts_with("windows"), release.asset.ends_with(".zip"));
}
