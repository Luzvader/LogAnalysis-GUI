use super::*;
use serde::Serialize;

#[derive(Default, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Counts {
    non_empty: i64,
    empty: i64,
    absent: i64,
    unusable: i64,
}

pub fn coverage(db: &Connection, filter: &Value, groups: &[String]) -> Result<Value> {
    let mut columns: HashMap<&str, Vec<&str>> = ["timestamp", "action", "src_ip", "dst_ip"]
        .into_iter()
        .map(|k| (k, vec![k]))
        .collect();
    for group in groups {
        columns
            .entry(group)
            .or_insert_with(|| group.split('|').collect());
    }
    let mut total = 0i64;
    let mut counts: HashMap<_, _> = columns
        .keys()
        .map(|&name| (name, Counts::default()))
        .collect();
    snapshot(db, |db| {
        let f = Filter::new(db, filter)?;
        let mut keys = f.keys();
        keys.extend(columns.values().flatten().map(|k| format!("f{k}")));
        walk(db, &f, 0, Some(&keys), |_, selected| {
            for (row, t) in selected.into_iter().flatten() {
                total += 1;
                let fields = &row["Fields"];
                for (&name, stat) in &mut counts {
                    if name == "raw" {
                        stat.non_empty += 1;
                        continue;
                    }
                    let mut values = columns[name]
                        .iter()
                        .filter_map(|k| field(fields, k))
                        .peekable();
                    if values.peek().is_none() {
                        stat.absent += 1;
                    } else if values.all(str::is_empty) {
                        stat.empty += 1;
                    } else if name == "timestamp"
                        && if f.time_field.is_empty() {
                            t.0 == UNDATED
                        } else {
                            crate::db::event_time(text(fields, "timestamp")).is_none()
                        }
                    {
                        stat.unusable += 1;
                    } else {
                        stat.non_empty += 1;
                    }
                }
            }
            Ok(true)
        })
    })?;
    Ok(json!({"Total":total,"Fields":counts}))
}

pub fn session_coverage(db: &Connection, filter: &Value) -> Result<Value> {
    let mut counts: HashMap<String, HashMap<&str, i64>> = HashMap::new();
    snapshot(db, |db| {
        let mut f = Filter::new(db, filter)?;
        f.session.clear();
        let mut keys = f.keys();
        keys.extend(filter::SESSION_KEYS.iter().map(|k| format!("f{k}")));
        walk(db, &f, 0, Some(&keys), |_, selected| {
            let mut rows = selected.into_iter().flatten().peekable();
            if let Some((row, _)) = rows.peek() {
                let by_phase = counts.entry(text(row, "Source").to_owned()).or_default();
                for (event, _) in rows {
                    *by_phase.entry(phase(&event["Fields"])).or_default() += 1;
                }
            }
            Ok(true)
        })
    })?;
    Ok(serde_json::to_value(counts)?)
}

struct Histogram {
    start: i64,
    step: i64,
    bins: [i64; 96],
    undated: i64,
}
impl Histogram {
    // The initial timeline needs only the chronological index. Count each bin without
    // reconstructing JSON rows or fetching the original records.
    fn indexed(&mut self, db: &Connection, f: &Filter) -> Result<i64> {
        let (lo, hi) = f.bounds();
        let mut stmt =
            db.prepare_cached("SELECT count(*) FROM timeline WHERE sec>=? AND sec<=?")?;
        if hi == UNDATED {
            self.undated = stmt.query_row([UNDATED, UNDATED], |r| r.get(0))?;
        }
        let mut start = self.start;
        for count in &mut self.bins {
            let end = start
                .checked_add(self.step)
                .context("intervalo fuera de rango")?;
            if start > hi {
                break;
            }
            *count = stmt.query_row([lo.max(start), hi.min(end - 1).min(UNDATED - 1)], |r| {
                r.get(0)
            })?;
            start = end;
        }
        Ok(self.bins.iter().sum::<i64>() + self.undated)
    }
    fn new(db: &Connection, f: &Filter) -> Result<Self> {
        let mut hist = Self {
            start: 0,
            step: 0,
            bins: [0; 96],
            undated: 0,
        };
        if !f.custom_clock() {
            let (mut lo,mut hi):(i64,i64)=db.query_row("SELECT coalesce(min(lo),0),coalesce(max(hi),0) FROM blocks
                WHERE (lo!=0 OR hi!=0 OR EXISTS(SELECT 1 FROM cols WHERE block=blocks.id AND k='ts'))
                AND (?1='' OR source=?1) AND (?2='' OR member=?2)",params![f.source,f.member],|r|Ok((r.get(0)?,r.get(1)?)))?;
            if f.from != 0 {
                lo = lo.max(f.from);
            }
            if f.to != 0 {
                hi = hi.min(f.to);
            }
            hist.start = lo;
            hist.step = (hi.saturating_sub(lo) / 96 + 1).max(1);
        }
        Ok(hist)
    }

    fn observe(&mut self, sec: i64) -> Result<()> {
        if sec == UNDATED {
            self.undated += 1;
            return Ok(());
        }
        if self.step == 0 {
            self.start = sec;
            self.step = 1;
        }
        // Widen aligned pairs when derived clocks exceed the observed interval.
        while sec < self.start || sec.saturating_sub(self.start) >= self.step.saturating_mul(96) {
            let mut next = [0; 96];
            let base = if sec < self.start {
                self.start = self
                    .start
                    .checked_sub(self.step.saturating_mul(96))
                    .context("intervalo fuera de rango")?;
                48
            } else {
                0
            };
            for (i, n) in self.bins.iter().enumerate() {
                next[base + i / 2] += n;
            }
            self.step = self
                .step
                .checked_mul(2)
                .context("intervalo fuera de rango")?;
            self.bins = next;
        }
        self.bins[((sec - self.start) / self.step) as usize] += 1;
        Ok(())
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "PascalCase")]
struct CorrelationStats {
    sources: usize,
    missing_session: i64,
    missing_protocol: i64,
    multiple_sessions: bool,
    includes_origin: bool,
    #[serde(skip)]
    first_session: String,
}
impl CorrelationStats {
    fn observe(&mut self, row: &Value, origin: i64) {
        self.includes_origin |= row["ID"] == origin;
        let fields = &row["Fields"];
        if text(fields, "protocol").is_empty() {
            self.missing_protocol += 1;
        }
        let id = filter::session_id(fields);
        if id.is_empty() {
            self.missing_session += 1;
        } else if self.first_session.is_empty() {
            self.first_session = id.to_owned();
        } else if self.first_session != id {
            self.multiple_sessions = true;
        }
    }
}

pub fn summary(db: &Connection, q: &Value) -> Result<Value> {
    summarize(db, q, &[], |_| Ok(()))
}

pub(super) fn summarize(
    db: &Connection,
    q: &Value,
    extra: &[&str],
    mut observe: impl FnMut(&Value) -> Result<()>,
) -> Result<Value> {
    let q = Query::parse(q)?;
    snapshot(db, |db| {
        let f = Filter::new(db, &q.filter)?;
        let mut hist = Histogram::new(db, &f)?;
        let mut total = 0i64;
        let mut counts: HashMap<&str, HashMap<String, i64>> = q
            .charts
            .iter()
            .map(|k| (k.as_str(), HashMap::new()))
            .collect();
        let mut limited = HashMap::new();
        let mut sources = HashSet::new();
        let mut correlation = CorrelationStats::default();
        let mut keys = f.keys();
        keys.extend(q.charts.iter().map(|k| format!("f{k}")));
        keys.extend(extra.iter().map(|k| format!("f{k}")));
        if keys.is_empty()
            && f.source.is_empty()
            && f.member.is_empty()
            && f.rule.is_empty()
            && !f.custom_clock()
        {
            total = hist.indexed(db, &f)?;
        } else {
            walk(db, &f, 0, Some(&keys), |_, selected| {
                let mut seen = false;
                for (row, t) in selected.into_iter().flatten() {
                    total += 1;
                    observe(&row)?;
                    hist.observe(t.0)?;
                    if let Some(c) = &f.correlation {
                        if !seen {
                            sources.insert(text(&row, "Source").to_owned());
                            seen = true;
                        }
                        correlation.observe(&row, c.origin);
                    }
                    for (&key, chart) in &mut counts {
                        if limited.contains_key(key) {
                            continue;
                        }
                        if let Some(value) = field(&row["Fields"], key).filter(|v| !v.is_empty()) {
                            if value.len() > 256
                                || chart.len() >= 100_000 && !chart.contains_key(value)
                            {
                                limited.insert(key, true);
                                chart.clear();
                            } else if let Some(count) = chart.get_mut(value) {
                                *count += 1;
                            } else {
                                chart.insert(value.to_owned(), 1);
                            }
                        }
                    }
                }
                Ok(true)
            })?;
        }
        for chart in counts.values_mut() {
            if chart.len() > 12 {
                let mut entries: Vec<_> = chart.drain().collect();
                entries.select_nth_unstable_by(12, |a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                chart.extend(entries.into_iter().take(12));
            }
        }
        let mut result = json!({"Total":total,"Undated":hist.undated,"Start":hist.start,"Step":hist.step.max(1),"Bins":hist.bins.as_slice(),"Counts":counts,"Limited":limited});
        if f.correlation.is_some() {
            correlation.sources = sources.len();
            result["Correlation"] = serde_json::to_value(correlation)?;
        }
        Ok(result)
    })
}
