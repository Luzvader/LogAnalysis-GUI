//! Compile the documented single-event Sigma subset before touching the case.
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use regex::Regex;
use serde_json::Value;
use serde_yaml::Value as Yaml;
use std::{collections::BTreeMap, net::IpAddr, rc::Rc};

type Test = Rc<dyn Fn(&Value) -> bool>;
type Selections = BTreeMap<String, Test>;

fn combine(all: bool, mut tests: Vec<Test>) -> Result<Test> {
    ensure!(!tests.is_empty(), "selección Sigma vacía");
    if tests.len() == 1 {
        return Ok(tests.remove(0));
    }
    Ok(Rc::new(move |row| {
        tests.iter().all(|test| test(row) == all) == all
    }))
}

fn one_or_many(value: &Yaml) -> &[Yaml] {
    value
        .as_sequence()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(value))
}

pub(super) fn compile(source: &str) -> Result<(Test, String)> {
    let doc: Yaml = serde_yaml::from_str(source)?;
    let rule = doc.as_mapping().context("regla Sigma inválida")?;
    for k in ["correlation", "filter", "action"] {
        ensure!(!rule.contains_key(k), "directiva Sigma no admitida {k}")
    }
    let detection = doc["detection"]
        .as_mapping()
        .context("falta detection en la regla Sigma")?;
    let mut selections = Selections::new();
    for (name, selection) in detection {
        let name = name.as_str().context("nombre de selección inválido")?;
        if name == "condition" {
            continue;
        }
        ensure!(
            name != "timeframe",
            "las reglas Sigma se evalúan por evento, sin timeframe"
        );
        let mut alternatives = vec![];
        for item in one_or_many(selection) {
            if item.is_string() && selection.is_sequence() {
                alternatives.push(field("raw|contains", item)?);
            } else {
                let mut tests = vec![];
                for (key, value) in item.as_mapping().context("selección Sigma inválida")? {
                    let key = key.as_str().context("nombre de campo inválido")?;
                    tests.push(field(key, value).with_context(|| format!("{name}.{key}"))?);
                }
                alternatives.push(combine(true, tests)?);
            }
        }
        selections.insert(name.to_string(), combine(false, alternatives)?);
    }
    let mut conditions = vec![];
    for value in one_or_many(&doc["detection"]["condition"]) {
        let expression = value
            .as_str()
            .filter(|s| s.len() <= 2048)
            .context("condition requiere texto de hasta 2048 bytes")?;
        let spaced = expression.replace('(', " ( ").replace(')', " ) ");
        let mut tokens = spaced.split_whitespace().peekable();
        conditions.push(condition(&mut tokens, &selections, 0, 0)?);
        ensure!(tokens.next().is_none(), "condición Sigma no admitida");
    }
    Ok((
        combine(false, conditions)?,
        doc["author"].as_str().unwrap_or_default().trim().to_owned(),
    ))
}

type Tokens<'a> = std::iter::Peekable<std::str::SplitWhitespace<'a>>;

fn condition(
    tokens: &mut Tokens<'_>,
    selections: &Selections,
    precedence: u8,
    depth: usize,
) -> Result<Test> {
    ensure!(depth <= 64, "condición Sigma demasiado profunda");
    if precedence < 2 {
        let op = if precedence == 0 { "or" } else { "and" };
        let mut terms = vec![condition(tokens, selections, precedence + 1, depth)?];
        while tokens.next_if_eq(&op).is_some() {
            terms.push(condition(tokens, selections, precedence + 1, depth)?);
        }
        return combine(precedence == 1, terms);
    }
    match tokens.next().context("condición Sigma incompleta")? {
        "not" => {
            let test = condition(tokens, selections, 2, depth + 1)?;
            Ok(Rc::new(move |row| !test(row)))
        }
        "(" => {
            let test = condition(tokens, selections, 0, depth + 1)?;
            ensure!(tokens.next() == Some(")"), "falta cerrar paréntesis");
            Ok(test)
        }
        count @ ("1" | "all") if tokens.next_if_eq(&"of").is_some() => {
            let name = tokens.next().context("falta el patrón Sigma")?;
            let pattern = wildcard(if name == "them" { "*" } else { name }, "cased")?;
            let tests = selections
                .iter()
                .filter(|(k, _)| !k.starts_with('_') && pattern.is_match(k))
                .map(|(_, v)| v.clone())
                .collect();
            combine(count == "all", tests)
        }
        name => selections
            .get(name)
            .cloned()
            .with_context(|| format!("selección desconocida {name}")),
    }
}

fn lookup<'a>(row: &'a Value, name: &str) -> Option<&'a str> {
    if name == "raw" {
        row["Raw"].as_str()
    } else {
        row["Fields"][name].as_str()
    }
}

fn field(key: &str, value: &Yaml) -> Result<Test> {
    let key = if key == "|all" {
        "raw|contains|all"
    } else {
        key
    };
    let all = key.ends_with("|all");
    let key = key.strip_suffix("|all").unwrap_or(key);
    let (name, modifier) = key.split_once('|').unwrap_or((key, ""));
    ensure!(
        !name.is_empty() && !key.ends_with('|'),
        "nombre de campo o modificador vacío"
    );
    let different = matches!(modifier, "neq" | "fieldref|neq");
    let values = one_or_many(value);
    ensure!(
        !all || values.len() > 1,
        "all requiere al menos dos valores"
    );
    let mut tests: Vec<Test> = vec![];
    for v in values {
        ensure!(
            !v.is_null() || value.is_null() && modifier.is_empty(),
            "null requiere una selección independiente"
        );
        let name = name.to_owned();
        if matches!(modifier, "fieldref" | "fieldref|neq") {
            let other = v
                .as_str()
                .filter(|v| !v.trim().is_empty())
                .context("fieldref requiere un nombre de campo")?
                .to_owned();
            tests.push(Rc::new(move |row| {
                lookup(row, &name)
                    .zip(lookup(row, &other))
                    .is_some_and(|(a, b)| a.to_lowercase().eq(&b.to_lowercase()) != different)
            }));
        } else {
            let check = compare(if different { "" } else { modifier }, v)?;
            tests.push(Rc::new(move |row| {
                let actual = lookup(row, &name);
                (!different || actual.is_some()) && check(actual) != different
            }));
        }
    }
    combine(all || different, tests)
}

type Check = Box<dyn Fn(Option<&str>) -> bool>;

fn compare(modifier: &str, v: &Yaml) -> Result<Check> {
    let expected = match v {
        Yaml::Null if modifier.is_empty() => return Ok(Box::new(|v| v.is_none())),
        Yaml::Bool(b) => b.to_string(),
        Yaml::String(s) => s.clone(),
        Yaml::Number(n) if !n.is_f64() => n.to_string(),
        _ => bail!("valor Sigma no admitido"),
    };
    let re = match modifier {
        "exists" => {
            let exists = v.as_bool().context("exists requiere true o false")?;
            return Ok(Box::new(move |v| v.is_some() == exists));
        }
        "cidr" => {
            let network: IpNet = expected.parse()?;
            return Ok(Box::new(move |v| {
                v.and_then(|s| s.parse::<IpAddr>().ok())
                    .is_some_and(|ip| network.contains(&ip) || network.contains(&ip.to_canonical()))
            }));
        }
        "gt" | "gte" | "lt" | "lte" => {
            let target: i64 = expected.parse()?;
            let greater = modifier.starts_with('g');
            let equal = modifier.ends_with('e');
            return Ok(Box::new(move |v| {
                v.and_then(|s| s.parse::<i64>().ok()).is_some_and(|n| {
                    if n == target {
                        equal
                    } else {
                        (n > target) == greater
                    }
                })
            }));
        }
        "" if !expected.contains(['*', '?', '\\']) && expected.is_ascii() => {
            return Ok(Box::new(move |v| {
                v.is_some_and(|s| s.eq_ignore_ascii_case(&expected))
            }));
        }
        "" | "contains" | "startswith" | "endswith" | "cased" | "contains|cased"
        | "startswith|cased" | "endswith|cased" => wildcard(&expected, modifier)?,
        "re" => Regex::new(&expected)?,
        "re|i" | "re|m" | "re|s" => Regex::new(&format!("(?{}){expected}", &modifier[3..]))?,
        _ => bail!("modificador Sigma no admitido {modifier}"),
    };
    Ok(Box::new(move |v| v.is_some_and(|s| re.is_match(s))))
}

fn wildcard(pattern: &str, modifier: &str) -> Result<Regex> {
    let mut re = if modifier.ends_with("cased") {
        "(?s)"
    } else {
        "(?si)"
    }
    .to_owned();
    let mode = modifier.trim_end_matches("cased").trim_end_matches('|');
    if matches!(mode, "" | "startswith") {
        re.push('^')
    }
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            '\\' if matches!(chars.peek(), Some('\\' | '*' | '?')) => {
                re.push('\\');
                re.push(chars.next().unwrap());
            }
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    if matches!(mode, "" | "endswith") {
        re.push('$')
    }
    Ok(Regex::new(&re)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sigma_modifiers() {
        let record = serde_json::json!({"Fields":{"action":"DENY","note":"a*b","port":"443","verdict":"deny","empty":""},"Raw":"port=443 action=DENY"});
        for (fields, expect) in [
            ("action|neq: [allow, drop], port|gte: 443", true),
            ("action|neq: [allow, deny]", false),
            ("unknown|neq: deny", false),
            ("action|fieldref: verdict", true),
            ("action|fieldref|neq: missing", false),
            ("action|cased: 'D*', note: 'a\\*b'", true),
            ("action|cased: 'd*'", false),
            ("empty: '', extra: null", true),
            ("extra: ''", false),
            ("raw|re|i: 'action=deny$'", true),
            ("'|all': ['PORT', 'deny']", true),
        ] {
            let source = format!("detection: {{a: {{{fields}}}, condition: a}}");
            let (test, _) = compile(&source).unwrap();
            assert_eq!(test(&record), expect, "{fields}");
        }
    }

    #[test]
    fn reject_invalid() {
        for expr in [
            "a: [x], condition: not missing",
            "a: [x], condition: all of missing*",
            "a: [x], a: [y], condition: a",
            "a: {}, condition: a",
            "a: {action: [deny, null]}, condition: a",
            "a: {action|neq: null}, condition: a",
            "a: {action|re: '['}, condition: a",
            "a: [x], condition: a or",
        ] {
            assert!(
                compile(&format!("detection: {{{expr}}}")).is_err(),
                "{expr}"
            );
        }
    }
}
