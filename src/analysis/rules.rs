use super::{sigma, text};
use anyhow::{Result, anyhow, bail, ensure};
use boreal::{
    compiler::{CompilerBuilder, CompilerParams},
    scanner::ScanParams,
};
use boreal_parser::{
    expression::{Expression, ExpressionKind, ForSelection},
    file::YaraFileComponent,
    rule::{MetadataValue, VariableDeclarationValue},
};
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{sync::LazyLock, time::Duration};

fn template(file: &str, source: &str, name: &str, description: &str, fields: &[&str]) -> Value {
    let (kind, origin, name, description, author) = if file.ends_with(".yar") {
        let origin = if file.starts_with("public/") {
            "signature-base"
        } else {
            "LogAnalysis"
        };
        let (_, _, author) = yara_metadata(source).expect("YARA de biblioteca");
        (
            "yara",
            origin,
            name.to_owned(),
            description.to_owned(),
            author,
        )
    } else {
        let meta: Value = serde_yaml::from_str(source).expect("Sigma de biblioteca");
        let author = text(&meta["author"]).trim().to_owned();
        if file.starts_with("public/") {
            (
                "sigma",
                "SigmaHQ",
                text(&meta["title"]).to_owned(),
                text(&meta["description"]).to_owned(),
                author,
            )
        } else {
            (
                "sigma",
                "LogAnalysis",
                name.to_owned(),
                description.to_owned(),
                author,
            )
        }
    };
    json!({"Name":name,"Kind":kind,"Source":source,"Description":description,"Origin":origin,"Author":author,"Fields":fields})
}

pub fn library() -> Value {
    macro_rules! rule {
        ($file:literal, $name:literal,$description:literal $(,$field:literal)*)=>{
            template($file,include_str!(concat!("../../internal/localrules/",$file)), $name,$description,&[$($field),*])
        }
    }
    static LIBRARY: LazyLock<Value> = LazyLock::new(|| {
        Value::Array(vec![
            rule!(
                "denied.yml",
                "Denegaciones de red",
                "Eventos bloqueados o rechazados por la política del firewall.",
                "action"
            ),
            rule!(
                "remote.yml",
                "Acceso remoto permitido",
                "Tráfico aceptado hacia puertos habituales de SSH, RDP o VNC.",
                "action",
                "protocol",
                "dst_port"
            ),
            rule!(
                "volume.yml",
                "Sesión de gran volumen",
                "Al menos 100 MiB en un registro. El total puede incluir ambos sentidos.",
                "bytes"
            ),
            rule!(
                "smb.yml",
                "SMB fuera de redes privadas",
                "TCP permitido hacia el puerto 445 desde una dirección privada a una no privada.",
                "src_ip",
                "dst_ip",
                "action",
                "protocol",
                "dst_port"
            ),
            rule!(
                "dns.yml",
                "DNS fuera de redes privadas",
                "Tráfico permitido a puertos 53 o 853. Ajusta las exclusiones a tus resolutores.",
                "src_ip",
                "dst_ip",
                "action",
                "protocol",
                "dst_port"
            ),
            rule!(
                "auth.yar",
                "Fallos de autenticación",
                "Mensajes de fallo de acceso en el texto original, incluso sin columnas normalizadas."
            ),
            rule!(
                "public/sigma/net_firewall_cleartext_protocols.yml",
                "",
                "",
                "dst_port",
                "action|blocked"
            ),
            rule!(
                "public/sigma/zeek_rdp_public_listener.yml",
                "",
                "",
                "src_ip",
                "dst_port",
                "protocol",
                "action"
            ),
            rule!(
                "public/sigma/net_dns_external_service_interaction_domains.yml",
                "",
                "",
                "query"
            ),
            rule!(
                "public/sigma/net_dns_pua_cryptocoin_mining_xmr.yml",
                "",
                "",
                "query"
            ),
            rule!(
                "public/sigma/net_dns_wildcard_dns_service.yml",
                "",
                "",
                "query"
            ),
            rule!(
                "public/sigma/proxy_ua_cryptominer.yml",
                "",
                "",
                "user_agent"
            ),
            rule!("public/sigma/proxy_ua_rclone.yml", "", "", "user_agent"),
            rule!(
                "public/sigma/proxy_raw_paste_service_access.yml",
                "",
                "",
                "url"
            ),
            rule!(
                "public/sigma/zeek_http_webdav_put_request.yml",
                "",
                "",
                "user_agent",
                "method",
                "dst_ip"
            ),
            rule!(
                "public/yara/stratum.yar",
                "URI de minería Stratum",
                "Busca referencias a Stratum en el texto de la sesión o de la URL."
            ),
            rule!(
                "public/yara/jndi.yar",
                "Referencias JNDI en HTTP",
                "Registros web y WAF que conservan las cadenas de la solicitud original."
            ),
            rule!(
                "public/yara/screenconnect.yar",
                "Solicitudes de ScreenConnect",
                "Patrones HTTP históricos de 2024 en registros de proxy o servidor web."
            ),
            rule!(
                "public/yara/servu.yar",
                "Direcciones IP de Serv-U",
                "Indicadores históricos de julio de 2021. Contrasta la fecha y el sentido del tráfico."
            ),
            rule!(
                "public/yara/tg3390.yar",
                "Dominios asociados a TG-3390",
                "Indicadores de 2015 en texto DNS, SNI o HTTP. Verifica la fecha y la titularidad."
            ),
        ])
    });
    LIBRARY.clone()
}

fn valid_expression(expr: &Expression, depth: usize) -> bool {
    use ExpressionKind::*;
    if depth > 64 {
        return false;
    }
    let child = |e: &Expression| valid_expression(e, depth + 1);
    match &expr.expr {
        Integer(_) | Filesize | Variable(_) => true,
        Not(e) => child(e),
        And(xs) | Or(xs) => xs.iter().all(child),
        Cmp { left, right, .. }
        | Eq(left, right)
        | NotEq(left, right)
        | Add(left, right)
        | Sub(left, right)
        | Mul(left, right)
        | Div(left, right)
        | Mod(left, right) => child(left) && child(right),
        VariableAt { offset, .. } => matches!(offset.expr, Integer(_)),
        For {
            selection,
            body: None,
            ..
        } => match selection {
            ForSelection::Any | ForSelection::All => true,
            ForSelection::Expr {
                expr,
                as_percent: false,
            } => matches!(expr.expr, Integer(1)),
            _ => false,
        },
        _ => false,
    }
}

fn yara_metadata(source: &str) -> Result<(usize, bool, String)> {
    let file = boreal_parser::parse(source).map_err(|_| anyhow!("sintaxis YARA inválida"))?;
    ensure!(!file.components.is_empty(), "falta la regla YARA");
    let mut authors = Vec::new();
    let mut count = 0;
    let mut complex = false;
    for component in file.components {
        let YaraFileComponent::Rule(rule) = component else {
            bail!("no se admiten módulos ni inclusiones YARA")
        };
        ensure!(
            valid_expression(&rule.condition, 0),
            "expresión YARA no admitida"
        );
        for meta in rule.metadatas {
            if meta.name.eq_ignore_ascii_case("author")
                && let MetadataValue::Bytes(bytes) = meta.value
            {
                let name = String::from_utf8_lossy(&bytes).trim().to_string();
                if !name.is_empty() && !authors.contains(&name) {
                    authors.push(name)
                }
            }
        }
        count += rule.variables.len();
        for var in rule.variables {
            ensure!(
                !var.modifiers.wide
                    && var.modifiers.base64.is_none()
                    && var.modifiers.xor.is_none(),
                "modificador YARA no admitido"
            );
            match var.value {
                VariableDeclarationValue::Regex(_) => complex = true,
                VariableDeclarationValue::HexString(tokens) => {
                    complex |= tokens
                        .iter()
                        .any(|t| !matches!(t, boreal_parser::hex_string::Token::Byte(_)))
                }
                VariableDeclarationValue::Bytes(bytes) => {
                    ensure!(!bytes.is_empty(), "cadena YARA vacía")
                }
            }
        }
    }
    Ok((count.max(1), complex, authors.join(", ")))
}

type Matcher = Box<dyn Fn(&Value) -> Result<bool>>;

fn compile(kind: &str, source: &str) -> Result<(Matcher, String)> {
    let source = source.trim_start_matches('\u{feff}');
    ensure!(
        !source.trim().is_empty() && source.len() <= 65536 && !source.contains('\0'),
        "se requiere una regla UTF-8 de hasta 64 KiB"
    );
    match kind.to_ascii_lowercase().as_str() {
        "sigma" => {
            let (test, author) = sigma::compile(source)?;
            Ok((Box::new(move |row| Ok(test(row))), author))
        }
        "yara" => {
            let (count, complex, author) = yara_metadata(source)?;
            let mut compiler = CompilerBuilder::new().build();
            compiler.set_params(
                CompilerParams::default()
                    .disable_includes(true)
                    .max_condition_depth(64),
            );
            compiler
                .add_rules_str(source)
                .map_err(|e| anyhow!("regla YARA inválida. {e}"))?;
            let mut scanner = compiler.finalize();
            scanner.set_scan_params(
                ScanParams::default().timeout_duration(Some(Duration::from_secs(1))),
            );
            Ok((
                Box::new(move |row| {
                    let raw = text(&row["Raw"]);
                    ensure!(
                        !complex || raw.len() <= 512,
                        "evento de más de 512 bytes con regex o hexadecimal complejo YARA. Use cadenas literales o Sigma raw|re"
                    );
                    ensure!(
                        raw.len() <= (2 << 20) / count,
                        "evento demasiado grande para el número de patrones YARA"
                    );
                    let hit = scanner
                        .scan_mem(raw.as_bytes())
                        .map_err(|(err, _)| anyhow!("error al evaluar YARA. {err}"))?;
                    Ok(!hit.rules.is_empty())
                }),
                author,
            ))
        }
        _ => bail!("tipo de regla desconocido"),
    }
}

pub(super) fn run(
    db: &mut Connection,
    rule: &Value,
    with_author: bool,
    mut cancelled: impl FnMut() -> bool,
) -> Result<Value> {
    let name = text(&rule["Name"]);
    ensure!(
        !name.trim().is_empty() && name.len() <= 160,
        "nombre de regla inválido"
    );
    let mut check = || -> Result<()> {
        ensure!(!cancelled(), "detección cancelada");
        Ok(())
    };
    check()?;
    let (test, author) = compile(text(&rule["Kind"]), text(&rule["Source"]))?;
    let yara = text(&rule["Kind"]).eq_ignore_ascii_case("yara");
    let raw = std::collections::HashSet::from(["raw".to_string()]);
    if !yara {
        crate::db::ensure_timeline(db)?;
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("DELETE FROM matches WHERE rule=?", [name])?;
    let mut count = 0i64;
    let mut upto = 0i64;
    {
        let mut blocks = tx.prepare("SELECT id,first,n FROM blocks ORDER BY id")?;
        let mut iter = blocks.query([])?;
        let mut save = tx.prepare("INSERT INTO matches VALUES(?,?,?)")?;
        while let Some(b) = iter.next()? {
            let id = b.get(0)?;
            let rows = if yara {
                crate::db::project(&tx, id, &raw)?
            } else {
                crate::db::rows(&tx, id)?
            };
            ensure!(
                rows.len() as i64 == b.get::<_, i64>(2)?,
                "bloque incompleto"
            );
            let mask = rows
                .iter()
                .map(|r| {
                    check()?;
                    test(r).map(u8::from)
                })
                .collect::<Result<Vec<_>>>()?;
            upto = b.get::<_, i64>(1)? + mask.len() as i64 - 1;
            let n = mask.iter().filter(|&&m| m != 0).count();
            if n > 0 {
                save.execute(params![name, id, mask])?;
                count += n as i64;
            }
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO runs VALUES(?,?,?)",
        params![name, upto, count],
    )?;
    check()?;
    tx.commit()?;
    Ok(if with_author {
        json!({"Count":count,"Author":author})
    } else {
        json!(count)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn library_rules() {
        let all = library();
        let rules = all.as_array().unwrap();
        assert_eq!(rules.len(), 20);
        for (i, r) in rules.iter().enumerate() {
            let (test, author) = compile(text(&r["Kind"]), text(&r["Source"]))
                .unwrap_or_else(|e| panic!("{} {e}", r["Name"]));
            assert_eq!(author, r["Author"]);
            if r["Origin"] != "LogAnalysis" {
                assert!(!author.is_empty());
                assert!(text(&r["Source"]).contains("DRL"));
                assert!(text(&r["Source"]).contains("https://github.com/"));
            }
            let event = json!({"Raw":"src=97.77.97.58:22","Fields":{"action":"allow","src_ip":"198.51.100.4","dst_port":"3389","protocol":"6"}});
            assert_eq!(
                test(&event).unwrap(),
                matches!(i, 1 | 7 | 18),
                "{}",
                r["Name"]
            );
            if i == 7 {
                let mut mapped = event;
                mapped["Fields"]["src_ip"] = json!("::ffff:10.0.0.5");
                assert!(!test(&mapped).unwrap());
            }
        }
    }
    #[test]
    fn checked_yara() {
        for s in [
            r#"include "invalid""#,
            r#"import "pe""#,
            "// no rule",
            r#"rule A{ strings: $d="text" wide condition: $d }"#,
            r#"rule A{ strings: $d="text" condition: 11 of them }"#,
            r#"rule A{ strings: $d="text" condition: not $bad }"#,
        ] {
            assert!(compile("yara", s).is_err(), "{s}");
        }
        let (test, _) = compile(
            "yara",
            r#"rule A{ strings: $d=/action=[a-z]+/ condition: $d }"#,
        )
        .unwrap();
        assert!(test(&json!({"Raw":"action=deny"})).unwrap());
        assert!(test(&json!({"Raw":"x".repeat(513)})).is_err());
        let (test,credits)=compile("yara",r#"
            rule One { meta: author = "Original" strings: $d={73 72 63} condition: $d at 0 and filesize < 100 }
            rule Two { meta: author = "Another" strings: $x1="login" nocase $skip="ignore" condition: 1 of ($x*) and not 1 of ($skip*) }
            rule Three { meta: author = "Original" strings: $d="action=deny" condition: $d }
        "#).unwrap();
        assert_eq!(credits, "Original, Another");
        for (raw, expected) in [
            ("src=192.0.2.1", true),
            ("msg=LOGIN", true),
            ("ignore login", false),
            ("action=deny", true),
            ("action=allow", false),
        ] {
            assert_eq!(test(&json!({"Raw":raw})).unwrap(), expected);
        }
    }
}

#[cfg(test)]
#[test]
fn matches_survive_failed_replacement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let id = crate::db::create(dir.path(), "test")?;
    let mut db = crate::db::open(dir.path(), &id)?;
    let source = format!(
        "devid=FGT logid=1 action=allow\ndevid=FGT logid=2 action=deny msg={}\n",
        "x".repeat(513)
    );
    crate::db::add(
        &dir.path().join(&id),
        &mut db,
        "source.log",
        &mut source.as_bytes(),
        None,
        &mut |_| Ok(()),
    )?;
    let mut rule = library()[0].clone();
    assert_eq!(
        run(&mut db, &rule, true, || false)?,
        json!({"Count":1,"Author":"LogAnalysis"})
    );
    rule["Kind"] = json!("yara");
    rule["Source"] = json!(r#"rule Test { strings: $d=/action=allow/ condition: $d }"#);
    assert!(run(&mut db, &rule, false, || false).is_err());
    let q = json!({"Filter":{"Rule":rule["Name"]}});
    let rows = crate::query::search(&db, &q)?;
    assert_eq!(rows["Rows"][0]["Fields"]["action"], "deny");
    rule["Source"] = json!(r#"rule Test { strings: $d="action=allow" condition: $d }"#);
    assert_eq!(run(&mut db, &rule, false, || false)?, 1);
    let rows = crate::query::search(&db, &q)?;
    assert_eq!(rows["Rows"][0]["Fields"]["action"], "allow");
    Ok(())
}

#[test]
fn cancelled_replacement_preserves_matches_and_total() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let id = crate::db::create(dir.path(), "test")?;
    let mut db = crate::db::open(dir.path(), &id)?;
    for action in ["allow", "allow", "deny"] {
        let source = format!("devid=FGT logid=1 action={action}\n");
        crate::db::add(
            &dir.path().join(&id),
            &mut db,
            "test.log",
            &mut source.as_bytes(),
            None,
            &mut |_| Ok(()),
        )?;
    }
    let mut rule = library()[0].clone();
    assert_eq!(run(&mut db, &rule, false, || false)?, 1);
    rule["Kind"] = json!("yara");
    rule["Source"] = json!(r#"rule Test { strings: $d="action=allow" condition: $d }"#);
    let q = json!({"Filter":{"Rule":rule["Name"]}});
    // One row per block. Cancel before row three, then just before commit.
    for stop in [4, 5] {
        let mut checks = 0;
        let result = run(&mut db, &rule, false, || {
            checks += 1;
            checks == stop
        });
        assert_eq!(result.unwrap_err().to_string(), "detección cancelada");
        let rows = crate::query::search(&db, &q)?;
        assert_eq!(rows["Rows"].as_array().unwrap().len(), 1);
        assert_eq!(rows["Rows"][0]["Fields"]["action"], "deny");
        let total: i64 = db.query_row(
            "SELECT count FROM runs WHERE rule=?",
            [text(&rule["Name"])],
            |r| r.get(0),
        )?;
        assert_eq!(total, 1);
    }
    assert_eq!(run(&mut db, &rule, false, || false)?, 2);
    Ok(())
}
