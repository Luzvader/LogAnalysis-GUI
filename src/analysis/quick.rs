const INSTRUCTION: &str = r#"Suggest up to eight distinct defensive investigation pivots for this firewall partition. Each pivot is an exact equality filter using only action, protocol and dst_port and exact observed values. The field histograms are independent. The top_joint_services array contains observed combinations, their event counts and the largest logged byte count for a single record in each group. Consider both high-volume traffic and unusual denied traffic where supported. Avoid changing only a port across many otherwise similar suggestions. Return only JSON {"suggestions":[{"filters":{"action":"deny","dst_port":"443"}}]}. Use an empty list when no useful filters exist. Never run or suggest actions, commands or detections."#;

use super::{assistant, digest, list, text};
use crate::db;
use anyhow::{Context, Result, anyhow, bail, ensure};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const FIELDS: [&str; 3] = ["action", "protocol", "dst_port"];
const MAX_CANDIDATES: usize = 32;
const MAX_SHOWN: usize = 8;
type Filters = BTreeMap<String, String>;
type Service = [String; 3];

#[derive(Default, PartialEq)]
struct Provider {
    endpoint: String,
    model: String,
    key: String,
}
impl Provider {
    fn configured() -> Self {
        let endpoint = assistant::interactive_endpoint();
        let model = std::env::var("LOGANALYSIS_AI_MODEL").unwrap_or_default();
        let key = std::env::var("LOGANALYSIS_AI_KEY").unwrap_or_default();
        if endpoint.is_empty()
            || model.trim() != model
            || model.is_empty()
            || model.len() > 160
            || model.contains(char::is_control)
            || key.len() > 4096
            || key.contains(char::is_control)
        {
            return Self::default();
        }
        Self {
            endpoint,
            model,
            key,
        }
    }
    fn scope(&self, id: &str) -> String {
        if self.endpoint.is_empty() {
            String::new()
        } else {
            digest(&["quick", id, &self.endpoint, &self.model, &self.key])
        }
    }
}

pub fn enabled() -> bool {
    !Provider::configured().endpoint.is_empty()
}

#[derive(Default, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Review {
    missing: [usize; 3],
    excluded: [usize; 3],
    last_response: i64,
    empty: usize,
    proposed: usize,
    invalid: usize,
    absent: usize,
    unobserved: usize,
    repeated: usize,
    limited: usize,
    no_match: usize,
    shown: usize,
    local_peak: bool,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "PascalCase")]
struct State {
    endpoint: String,
    model: String,
    scope: String,
    phase: String,
    error: String,
    result: String,
    consent: bool,
    version: i64,
    processed: usize,
    total: usize,
    sent: usize,
    partitions: usize,
    suggestions: Vec<Value>,
    review: Review,
}

#[derive(PartialEq, Copy, Clone)]
struct Version {
    sources: i64,
    block: i64,
    events: usize,
}

fn version(db: &Connection) -> Result<Version> {
    let (sources,block,n):(i64,i64,i64)=db.query_row("SELECT count(*), coalesce((SELECT max(id) FROM blocks),0), coalesce(sum(n),0) FROM sources",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    Ok(Version {
        sources,
        block,
        events: n.try_into()?,
    })
}

struct Entry {
    state: Value,
    cancel: CancellationToken,
}
impl Drop for Entry {
    fn drop(&mut self) {
        self.cancel.cancel()
    }
}

static JOBS: LazyLock<Mutex<HashMap<PathBuf, Entry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static WORKERS: Semaphore = Semaphore::const_new(2);

fn jobs() -> std::sync::MutexGuard<'static, HashMap<PathBuf, Entry>> {
    JOBS.lock().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn handle(op: &str, root: &Path, id: &str, action: &Value) -> Result<Value> {
    let path = root.join(id);
    if op == "sources-changed" && !jobs().contains_key(&path) {
        return Ok(Value::Null);
    }
    let db = db::open(root, id)?;
    let mut guard = jobs();
    let provider = Provider::configured();
    let scope = provider.scope(id);
    if guard.get(&path).is_some_and(|e| e.state["Scope"] != scope) {
        guard.remove(&path);
    }
    let current = guard.get(&path).map(|e| &e.state);
    let mut state = State {
        endpoint: provider.endpoint.clone(),
        model: provider.model.clone(),
        scope: scope.clone(),
        ..State::default()
    };
    if op == "quick-filters" {
        return Ok(current.cloned().unwrap_or_else(|| json!(state)));
    }
    if op == "sources-changed" {
        if current.is_none() {
            return Ok(Value::Null);
        }
    } else {
        ensure!(
            !scope.is_empty(),
            "configuración de IA deshabilitada o inválida"
        );
        ensure!(
            action["Scope"] == scope,
            "el alcance o proveedor de IA ha cambiado"
        );
        if op == "quick-filters-consent" && action["Consent"] != true {
            guard.remove(&path);
            return Ok(json!(state));
        }
    }
    let snapshot = version(&db)?;
    if op == "quick-filters-apply" {
        let invalid = "la propuesta de IA ya no está disponible";
        let ready = current.context(invalid)?;
        ensure!(
            ready["Phase"] == "ready"
                && ready["Version"] == snapshot.sources
                && action["Version"] == snapshot.sources
                && !text(&ready["Result"]).is_empty()
                && ready["Result"] == action["Result"],
            "{invalid}"
        );
        let index = usize::try_from(action["Index"].as_u64().context(invalid)?)?;
        return ready["Suggestions"].get(index).cloned().context(invalid);
    }
    if op == "quick-filters-retry" {
        ensure!(
            current.is_some(),
            "autoriza el análisis de IA para este caso"
        )
    }
    if let Some(old) = current
        && old["Version"] == snapshot.sources
        && !(op == "quick-filters-retry" && old["Phase"] == "failed")
    {
        return Ok(old.clone());
    }
    state.total = snapshot.events;
    state.consent = true;
    state.version = snapshot.sources;
    state.partitions = state.total.div_ceil(partition_size(state.total));
    state.phase = if state.total == 0 { "idle" } else { "running" }.to_owned();
    let response = json!(state);
    let cancel = CancellationToken::new();
    let runtime = assistant::runtime()?;
    guard.insert(
        path.clone(),
        Entry {
            state: response.clone(),
            cancel: cancel.clone(),
        },
    );
    if state.total > 0 {
        let root = root.to_path_buf();
        let id = id.to_owned();
        runtime.spawn(async move {
            let permit = tokio::select! {
                biased;
                _=cancel.cancelled()=>return,
                permit=WORKERS.acquire()=>permit,
            };
            runtime.spawn_blocking(move || {
                let _permit = permit;
                let update = |s: &State| -> Result<()> {
                    let mut guard = jobs();
                    ensure!(
                        !cancel.is_cancelled() && provider == Provider::configured(),
                        "análisis cancelado"
                    );
                    let entry = guard.get_mut(&path).context("análisis cancelado")?;
                    entry.state = json!(s);
                    Ok(())
                };
                let result = (|| -> Result<_> {
                    let db = db::open(&root, &id)?;
                    let answer = analyze(&db, snapshot, &provider, &mut state, &cancel, &update)?;
                    ensure!(version(&db)? == snapshot, "versión cambiada");
                    Ok(answer)
                })();
                match result {
                    Ok(suggestions) => {
                        state.phase = "ready".into();
                        state.result = data_encoding::HEXLOWER.encode(&rand::random::<[u8; 16]>());
                        state.suggestions = suggestions;
                    }
                    Err(e) => {
                        state.phase = "failed".into();
                        state.error = if let Some(provider) = e.downcast_ref::<ProviderError>() {
                            provider.0.clone()
                        } else {
                            "No se pudo completar el análisis del índice.".into()
                        };
                    }
                }
                let _ = update(&state);
            });
        });
    }
    Ok(response)
}

#[derive(Debug)]
struct ProviderError(String);
impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ProviderError {}

fn propose(provider: &Provider, data: &Value, cancel: &CancellationToken) -> Result<Vec<Value>> {
    let body = json!({"model":provider.model,"messages":[{"role":"system","content":INSTRUCTION},{"role":"user","content":data.to_string()}],"response_format":{"type":"json_object"},"max_completion_tokens":640});
    ensure!(*provider == Provider::configured(), "análisis cancelado");
    let reply=assistant::runtime()?.block_on(async {
        tokio::select!{
            biased;
            _=cancel.cancelled()=>bail!("análisis cancelado"),
            result=assistant::completion(&provider.endpoint,&provider.key,body.to_string())=>result.map_err(|e|anyhow!(ProviderError(e.to_string()))),
        }
    })?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Proposals {
        suggestions: Vec<Value>,
    }
    let content = text(&reply["choices"][0]["message"]["content"]);
    let parsed = serde_json::from_str::<Proposals>(content)
        .ok()
        .filter(|p| p.suggestions.len() <= MAX_SHOWN)
        .ok_or_else(|| {
            ProviderError(
                "Se esperaba un objeto JSON con una lista de hasta ocho propuestas en suggestions."
                    .into(),
            )
        })?;
    Ok(parsed.suggestions)
}

fn partition_size(events: usize) -> usize {
    4096.max(events.div_ceil(64))
}

fn allowed(k: &str, s: &str) -> bool {
    match k {
        "action" => matches!(
            s.to_ascii_lowercase().as_str(),
            "accept"
                | "allow"
                | "block"
                | "built"
                | "close"
                | "create"
                | "deny"
                | "discard"
                | "drop"
                | "pass"
                | "permit"
                | "reject"
                | "reset"
                | "reset-both"
                | "reset-client"
                | "reset-server"
                | "timeout"
        ),
        "protocol" => matches!(
            s.to_ascii_lowercase().as_str(),
            "6" | "17"
                | "1"
                | "58"
                | "tcp"
                | "udp"
                | "icmp"
                | "icmp6"
                | "icmpv6"
                | "sctp"
                | "gre"
                | "esp"
                | "ah"
                | "igmp"
        ),
        "dst_port" => s.parse::<u16>().is_ok_and(|n| n.to_string() == s),
        _ => false,
    }
}

#[derive(Default, Serialize)]
struct Histogram {
    values: BTreeMap<String, usize>,
    other: usize,
    missing: usize,
}

#[derive(Default)]
struct Partition {
    events: usize,
    fields: [Histogram; 3],
    services: HashMap<Service, (usize, u64)>,
}

impl Partition {
    fn add(&mut self, row: &Value) {
        self.events += 1;
        let mut service = Service::default();
        for (i, key) in FIELDS.iter().enumerate() {
            let field = &mut self.fields[i];
            let value = text(&row[*key]);
            if value.is_empty() {
                field.missing += 1
            } else if allowed(key, value) {
                *field.values.entry(value.to_string()).or_default() += 1;
                service[i] = value.to_string();
            } else {
                field.other += 1
            }
        }
        if service.iter().all(|s| !s.is_empty()) {
            let group = self.services.entry(service).or_default();
            group.0 += 1;
            group.1 = group.1.max(text(&row["bytes"]).parse().unwrap_or_default());
        }
    }

    fn summary(&mut self, state: &mut State) -> Value {
        let mut data =
            json!({"events":self.events,"total":state.total,"partition":state.sent+1,"fields":{}});
        for (i, key) in FIELDS.iter().enumerate() {
            let field = &mut self.fields[i];
            state.review.missing[i] += field.missing;
            state.review.excluded[i] += field.other;
            if field.values.len() > 48 {
                let mut order = std::mem::take(&mut field.values)
                    .into_iter()
                    .collect::<Vec<_>>();
                order.sort_unstable_by(|(ka, a), (kb, b)| b.cmp(a).then(ka.cmp(kb)));
                field.other += order.drain(48..).map(|(_, n)| n).sum::<usize>();
                field.values.extend(order);
            }
            data["fields"][key] = json!(field);
        }
        let mut services = std::mem::take(&mut self.services)
            .into_iter()
            .collect::<Vec<_>>();
        services.sort_unstable_by(|(ka, (na, ba)), (kb, (nb, bb))| {
            bb.cmp(ba).then(nb.cmp(na)).then(ka.cmp(kb))
        });
        if !services.is_empty() {
            data["top_joint_services"] = Value::Array(
                services
                    .into_iter()
                    .take(8)
                    .map(|(values, (events, n))| {
                        let mut item = json!({"events":events,"filters":{}});
                        for (field, v) in FIELDS.iter().zip(values) {
                            item["filters"][field] = json!(v)
                        }
                        if n > 0 {
                            item["max_record_bytes"] = json!(n)
                        }
                        item
                    })
                    .collect(),
            );
        }
        data
    }

    fn candidate(&self, data: &Value, item: &Value, review: &mut Review) -> Option<Candidate> {
        review.proposed += 1;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Proposal {
            filters: Filters,
        }
        let parsed = serde_json::from_value::<Proposal>(item.clone()).ok();
        let Some(Proposal { filters }) = parsed.filter(|p| {
            !p.filters.is_empty() && p.filters.keys().all(|k| FIELDS.contains(&k.as_str()))
        }) else {
            review.invalid += 1;
            return None;
        };
        if let Some(service) = list(&data["top_joint_services"])
            .iter()
            .find(|row| row["filters"] == item["filters"])
        {
            return Some(Candidate {
                filters,
                weight: service["events"].as_u64()? as usize,
                ..Candidate::default()
            });
        }
        let mut weight = self.events;
        for (i, key) in FIELDS.iter().enumerate() {
            if let Some(value) = filters.get(*key) {
                let field = &self.fields[i];
                let Some(&n) = field.values.get(value) else {
                    if field.missing == self.events {
                        review.absent += 1
                    } else {
                        review.unobserved += 1
                    }
                    return None;
                };
                weight = weight.min(n);
            }
        }
        Some(Candidate {
            filters,
            weight,
            ..Candidate::default()
        })
    }
}

#[derive(Default)]
struct Candidate {
    filters: Filters,
    weight: usize,
    count: usize,
    peak: u64,
}

impl Candidate {
    fn redundant(&self, other: &Self) -> bool {
        if self.count != other.count {
            return false;
        }
        let (small, large) = if self.filters.len() < other.filters.len() {
            (&self.filters, &other.filters)
        } else {
            (&other.filters, &self.filters)
        };
        small.iter().all(|(k, v)| large.get(k) == Some(v))
    }
}

fn accept(
    partition: &Partition,
    summary: &Value,
    proposals: &[Value],
    review: &mut Review,
    candidates: &mut Vec<Candidate>,
) {
    review.last_response = chrono::Utc::now().timestamp();
    if proposals.is_empty() {
        review.empty += 1
    }
    for item in proposals {
        let Some(mut c) = partition.candidate(summary, item, review) else {
            continue;
        };
        if let Some(i) = candidates.iter().position(|old| old.filters == c.filters) {
            review.repeated += 1;
            c.weight = c.weight.min(candidates.remove(i).weight);
        }
        candidates.push(c);
        candidates.sort_by(|a, b| {
            (a.weight, a.filters.len(), &a.filters).cmp(&(b.weight, b.filters.len(), &b.filters))
        });
        if candidates.len() > MAX_CANDIDATES {
            candidates.pop();
            review.limited += 1;
        }
    }
}

fn include_peak(candidates: &mut Vec<Candidate>, peak: Candidate, review: &mut Review) {
    if peak.peak == 0 {
        return;
    }
    if let Some(i) = candidates.iter().position(|c| c.filters == peak.filters) {
        candidates.remove(i);
    } else {
        review.local_peak = true;
        if candidates.len() == MAX_CANDIDATES {
            candidates.pop();
            review.limited += 1
        }
    }
    candidates.insert(0, peak);
}

fn choose(candidates: &[Candidate], review: &mut Review) -> Vec<Value> {
    let mut chosen: Vec<usize> = vec![];
    let mut actions = HashSet::new();
    for (i, c) in candidates.iter().enumerate() {
        if c.count > 0
            && !chosen.iter().any(|&j| c.redundant(&candidates[j]))
            && actions.insert(c.filters.get("action"))
        {
            chosen.push(i);
            if chosen.len() == MAX_SHOWN {
                break;
            }
        }
    }
    for (i, c) in candidates.iter().enumerate() {
        if chosen.contains(&i) {
            continue;
        }
        if c.count == 0 {
            review.no_match += 1
        } else if chosen.iter().any(|&j| c.redundant(&candidates[j])) {
            review.repeated += 1
        } else if chosen.len() == MAX_SHOWN {
            review.limited += 1
        } else {
            chosen.push(i)
        }
    }
    let mut result = vec![];
    for i in chosen {
        let c = &candidates[i];
        let mut item = json!({"Filters":c.filters,"Count":c.count});
        if c.peak > 0 {
            item["LargestRecordBytes"] = json!(c.peak.to_string())
        }
        result.push(item);
    }
    review.shown = result.len().saturating_sub(usize::from(review.local_peak));
    result
}

// Release the SQLite read snapshot before waiting for a provider response.
fn walk(
    db: &Connection,
    snapshot: Version,
    cancel: &CancellationToken,
    volume: bool,
    mut visit: impl FnMut(&Value) -> Result<()>,
) -> Result<()> {
    let mut keys: HashSet<_> = FIELDS.iter().map(|k| format!("f{k}")).collect();
    if volume {
        keys.insert("fbytes".into());
    }
    let mut total = 0;
    let mut last = 0i64;
    while last < snapshot.block {
        ensure!(!cancel.is_cancelled(), "análisis cancelado");
        let tx = db.unchecked_transaction()?;
        last = tx.query_row(
            "SELECT id FROM blocks WHERE id>? AND id<=? ORDER BY id LIMIT 1",
            [last, snapshot.block],
            |r| r.get(0),
        )?;
        let rows = db::project(&tx, last, &keys)?;
        tx.commit()?;
        total += rows.len();
        for row in rows {
            visit(&row["Fields"])?;
        }
    }
    ensure!(total == snapshot.events, "cobertura incompleta del índice");
    Ok(())
}

fn analyze(
    db: &Connection,
    snapshot: Version,
    provider: &Provider,
    state: &mut State,
    cancel: &CancellationToken,
    update: &dyn Fn(&State) -> Result<()>,
) -> Result<Vec<Value>> {
    let mut partition = Partition::default();
    let mut candidates = vec![];
    let mut peak = Candidate::default();
    let size = partition_size(snapshot.events);
    walk(db, snapshot, cancel, true, |fields| {
        partition.add(fields);
        state.processed += 1;
        if partition.events == size || state.processed == snapshot.events {
            let summary = partition.summary(state);
            let best = &summary["top_joint_services"][0];
            if let Some(n) = best["max_record_bytes"].as_u64()
                && n > peak.peak
            {
                peak.peak = n;
                peak.filters = serde_json::from_value(best["filters"].clone())?;
            }
            ensure!(version(db)? == snapshot, "versión cambiada");
            update(state)?;
            let proposals = propose(provider, &summary, cancel)?;
            state.sent += 1;
            accept(
                &partition,
                &summary,
                &proposals,
                &mut state.review,
                &mut candidates,
            );
            partition = Partition::default();
            update(state)?;
        }
        Ok(())
    })?;
    ensure!(
        partition.events == 0 && state.sent == state.partitions,
        "cobertura incompleta del análisis IA"
    );
    include_peak(&mut candidates, peak, &mut state.review);
    if candidates.is_empty() {
        return Ok(vec![]);
    }
    // One bit per candidate lets the exact count cost three lookups per event.
    let mut any = [0u32; 3];
    let mut matching: [HashMap<String, u32>; 3] = Default::default();
    for (i, c) in candidates.iter().enumerate() {
        for (k, key) in FIELDS.iter().enumerate() {
            if let Some(value) = c.filters.get(*key) {
                *matching[k].entry(value.clone()).or_default() |= 1 << i;
            } else {
                any[k] |= 1 << i
            }
        }
    }
    walk(db, snapshot, cancel, false, |fields| {
        let mut mask = u32::MAX;
        for (k, field) in FIELDS.iter().enumerate() {
            mask &= any[k]
                | matching[k]
                    .get(text(&fields[*field]))
                    .copied()
                    .unwrap_or_default();
        }
        while mask != 0 {
            candidates[mask.trailing_zeros() as usize].count += 1;
            mask &= mask - 1;
        }
        Ok(())
    })?;
    Ok(choose(&candidates, &mut state.review))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coverage_and_review() {
        for n in [0, 1, 4096, 4300, 262145, 10485760] {
            let size = partition_size(n);
            assert!(size >= 4096 && n.div_ceil(size) <= 64);
        }
        let mut state = State {
            total: 204,
            ..State::default()
        };
        let mut partition = Partition::default();
        for _ in 0..199 {
            partition.add(&json!({"action":"accept","protocol":"6","dst_port":"443","bytes":"9000000","raw":"PRIVATE"}))
        }
        for _ in 0..3 {
            partition.add(&json!({"action":"deny","protocol":"6","dst_port":"4444"}))
        }
        partition.add(&json!({"action":"PRIVATE","dst_port":"53"}));
        partition.add(&json!({"dst_port":"80"}));
        let summary = partition.summary(&mut state);
        assert!(!summary.to_string().contains("PRIVATE"));
        assert_eq!(
            summary["top_joint_services"][0]["max_record_bytes"],
            9000000
        );
        let proposals = json!([
            {"filters":{"action":"deny","dst_port":"4444"}},
            {"filters":{"action":"deny","protocol":"6","dst_port":"4444"}},
            {"filters":{"raw":"PRIVATE"}},
            {"filters":{"action":"accept","dst_port":"4444"}},
            {"filters":{"dst_port":"9"}},
            {"filters":{"action":"deny","protocol":"tcp","dst_port":"4444"}},
            {"filters":{"action":"deny","dst_port":"4444"}},
            {"filters":{"dst_port":[443]}}
        ]);
        let review = &mut state.review;
        let mut candidates = vec![];
        accept(
            &partition,
            &summary,
            list(&proposals),
            review,
            &mut candidates,
        );
        assert_eq!(candidates.len(), 3);
        for c in &mut candidates {
            if c.filters["action"] == "deny" {
                c.count = 3
            }
        }
        let peak = Candidate {
            filters: serde_json::from_value(summary["top_joint_services"][0]["filters"].clone())
                .unwrap(),
            peak: 9000000,
            count: 199,
            weight: 0,
        };
        include_peak(&mut candidates, peak, review);
        let chosen = choose(&candidates, review);
        assert_eq!(chosen.len(), 2);
        assert_eq!(chosen[0]["LargestRecordBytes"], "9000000");
        assert_eq!(chosen[1]["Count"], 3);
        assert_eq!(chosen[1]["Filters"], proposals[0]["filters"]);
        assert_eq!(
            (
                review.proposed,
                review.shown,
                review.repeated,
                review.invalid,
                review.no_match,
                review.unobserved
            ),
            (8, 1, 2, 2, 1, 2)
        );
        assert_eq!(review.missing, [1, 2, 0]);
        assert_eq!(review.excluded, [1, 0, 0]);
        assert!(review.local_peak);
    }
}
