//! All query endpoints share the same selection and read snapshot.
mod clock;
mod filter;
mod input;
mod stats;
#[cfg(test)]
mod tests;
mod traffic;

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use filter::{Filter, field, phase};
pub use filter::{block_actions, validate_filter};
pub use stats::{coverage, session_coverage, summary};
pub use traffic::{summary_traffic, traffic};

type Time = (i64, i64);
const UNDATED: i64 = 1 << 62;
type Progress<'a> = dyn FnMut(i64, &[Value]) -> Result<()> + 'a;

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}
fn first<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .map(|k| text(v, k))
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}

fn decode<T: serde::de::DeserializeOwned + Default>(v: &Value) -> Result<T> {
    if v.is_null() {
        return Ok(T::default());
    }
    let mut obj = v.as_object().context("consulta no válida")?.clone();
    // Legacy views may store null instead of an empty map or list.
    obj.retain(|_, v| !v.is_null());
    Ok(serde_json::from_value(Value::Object(obj))?)
}

fn snapshot<T>(db: &Connection, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    if !db.is_autocommit() {
        return f(db);
    }
    let tx = db.unchecked_transaction()?;
    let result = f(&tx)?;
    tx.commit()?;
    Ok(result)
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Query {
    filter: Value,
    charts: Vec<String>,
    after: i64,
    order: String,
    limit: i64,
}

impl Query {
    fn parse(value: &Value) -> Result<Self> {
        let q: Self = decode(value)?;
        ensure!(q.charts.len() <= 12, "demasiados campos en la consulta");
        Ok(q)
    }
}

fn event(db: &Connection, id: i64, f: &Filter) -> Result<(Value, Time)> {
    let (block, sec, nano): (i64, i64, i64) = db
        .query_row(
            "SELECT block,sec,nano FROM timeline WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .context("evento de referencia no válido")?;
    let row = crate::db::rows(db, block)?
        .into_iter()
        .find(|row| row["ID"] == id)
        .context("evento de referencia no válido")?;
    let time = f.time(&row, (sec, nano));
    Ok((row, time))
}

struct Block {
    id: i64,
    first: i64,
    count: i64,
}

type Selected = Vec<Option<(Value, Time)>>;

impl Block {
    fn load(
        &self,
        db: &Connection,
        f: &Filter,
        after: i64,
        keys: Option<&HashSet<String>>,
    ) -> Result<Selected> {
        ensure!(
            (1..=4096).contains(&self.count)
                && self.first > 0
                && self.first.checked_add(self.count).is_some(),
            "bloque del índice dañado"
        );
        let mask: Option<Vec<u8>> = if f.rule.is_empty() {
            None
        } else {
            Some(db.query_row(
                "SELECT mask FROM matches WHERE rule=? AND block=?",
                params![f.rule, self.id],
                |r| r.get(0),
            )?)
        };
        let mut stmt = db.prepare_cached(
            "SELECT id,block,sec,nano FROM timeline WHERE id>=? AND id<? ORDER BY id",
        )?;
        let mut clock = stmt.query(params![self.first, self.first + self.count])?;
        let filter_keys;
        let projection = if keys.is_none() {
            filter_keys = f.keys();
            (!filter_keys.is_empty()).then_some(&filter_keys)
        } else {
            keys
        };
        let events = match projection {
            Some(keys) => crate::db::project(db, self.id, keys)?,
            None => crate::db::rows(db, self.id)?,
        };
        ensure!(events.len() == self.count as usize, "bloque incompleto");
        let mut selected = Vec::with_capacity(events.len());
        let (lo, hi) = f.bounds();
        for (i, row) in events.into_iter().enumerate() {
            let item = clock.next()?.context("índice cronológico incompleto")?;
            let id = self.first + i as i64;
            ensure!(
                row["ID"] == id
                    && item.get::<_, i64>(0)? == id
                    && item.get::<_, i64>(1)? == self.id,
                "índice cronológico dañado"
            );
            let t = f.time(&row, (item.get(2)?, item.get(3)?));
            let hit = id > after
                && (lo..=hi).contains(&t.0)
                && mask
                    .as_ref()
                    .is_none_or(|m| m.get(i).is_some_and(|&n| n != 0))
                && f.matches(&row, t);
            selected.push(hit.then_some((row, t)));
        }
        if keys.is_none() && projection.is_some() && selected.iter().any(Option::is_some) {
            for (hit, row) in selected.iter_mut().zip(crate::db::rows(db, self.id)?) {
                if let Some((partial, _)) = hit {
                    *partial = row;
                }
            }
        }
        Ok(selected)
    }
}

const CRITERIA: &str = "
    AND (?1='' OR b.source=?1)
    AND (?2='' OR b.member=?2)
    AND (?3='' OR EXISTS(SELECT 1 FROM matches m WHERE m.block=b.id AND m.rule=?3))";

fn walk(
    db: &Connection,
    f: &Filter,
    after: i64,
    keys: Option<&HashSet<String>>,
    mut visit: impl FnMut(Block, Selected) -> Result<bool>,
) -> Result<()> {
    let (lo, hi) = f.bounds();
    let mut stmt=db.prepare_cached(&format!("SELECT b.id,b.first,b.n FROM blocks b
        WHERE b.first+b.n-1>?4 {CRITERIA}
        AND (?5 OR (b.hi>=?6 AND b.lo<=?7))
        AND (?8 OR EXISTS(SELECT 1 FROM marks k WHERE k.id>=b.first AND k.id<b.first+b.n AND (?9='' OR k.category=?9)))
        ORDER BY b.id"))?;
    let mut blocks = stmt.query(params![
        f.source,
        f.member,
        f.rule,
        after,
        f.custom_clock(),
        lo,
        hi,
        !f.marked && f.category.is_empty(),
        f.category
    ])?;
    while let Some(item) = blocks.next()? {
        let block = Block {
            id: item.get(0)?,
            first: item.get(1)?,
            count: item.get(2)?,
        };
        let selected = block.load(db, f, after, keys)?;
        if !visit(block, selected)? {
            break;
        }
    }
    Ok(())
}

pub fn selection(
    db: &Connection,
    filter: &Value,
    emit: &mut dyn FnMut(Value) -> Result<()>,
) -> Result<()> {
    snapshot(db, |db| {
        let f = Filter::new(db, filter)?;
        walk(db, &f, 0, None, |_, selected| {
            for (mut row, t) in selected.into_iter().flatten() {
                row.as_object_mut()
                    .context("registro inválido")?
                    .remove("Mark");
                f.decorate(&mut row, t.0);
                emit(row)?;
            }
            Ok(true)
        })
    })
}

struct Page {
    rows: Vec<Value>,
    size: usize,
    limit: usize,
    more: bool,
}
impl Page {
    fn push(&mut self, mut row: Value, t: Time, f: &Filter) -> bool {
        if self.rows.len() >= self.limit || self.size > 2 << 20 {
            self.more = true;
            return false;
        }
        f.decorate(&mut row, t.0);
        self.size += text(&row, "Raw").len();
        if let Some(fields) = row["Fields"].as_object() {
            self.size += fields
                .iter()
                .map(|(k, v)| k.len() + v.as_str().unwrap_or_default().len())
                .sum::<usize>();
        }
        self.rows.push(row);
        true
    }

    fn chronological(
        &mut self,
        db: &Connection,
        f: &Filter,
        after: i64,
        progress: &mut Progress,
    ) -> Result<()> {
        let (sec, nano): Time = if after == 0 {
            (i64::MIN, 0)
        } else {
            db.query_row("SELECT sec,nano FROM timeline WHERE id=?", [after], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?
            .context("página de registros no válida")?
        };
        let (lo, hi) = f.bounds();
        let mut stmt = db.prepare_cached(&format!(
            "SELECT t.id,b.id,b.first,b.n FROM timeline t INDEXED BY timeline_order
            CROSS JOIN blocks b ON b.id=t.block
            WHERE (t.sec,t.nano,t.id)>(?4,?5,?6) AND t.sec BETWEEN ?7 AND ?8 {CRITERIA}
            AND (?9 OR EXISTS(SELECT 1 FROM marks k WHERE k.id=t.id AND (?10='' OR k.category=?10)))
            ORDER BY t.sec,t.nano,t.id"
        ))?;
        let mut times = stmt.query(params![
            f.source,
            f.member,
            f.rule,
            sec,
            nano,
            after,
            lo,
            hi,
            !f.marked && f.category.is_empty(),
            f.category
        ])?;
        let mut scanned = 0;
        // Interleaved sources may revisit a block. Keep eligibility after dropping its large values.
        let mut cache: VecDeque<(i64, Selected)> = VecDeque::new();
        let mut masks: HashMap<i64, Vec<bool>> = HashMap::new();
        let mut fifo = VecDeque::new();
        while let Some(item) = times.next()? {
            scanned += 1;
            if scanned % 2048 == 0 {
                progress(scanned, &self.rows)?;
            }
            let id: i64 = item.get(0)?;
            let block = Block {
                id: item.get(1)?,
                first: item.get(2)?,
                count: item.get(3)?,
            };
            let index = id
                .checked_sub(block.first)
                .filter(|i| (0..block.count).contains(i))
                .context("índice cronológico dañado")? as usize;
            if masks
                .get(&block.id)
                .is_some_and(|mask| mask.get(index) == Some(&false))
            {
                continue;
            }
            let position = if let Some(pos) = cache.iter().position(|(id, _)| *id == block.id) {
                pos
            } else {
                if cache.len() == 4 {
                    cache.pop_front();
                }
                let group = block.load(db, f, 0, None)?;
                if !masks.contains_key(&block.id) {
                    if masks.len() == 2048
                        && let Some(old) = fifo.pop_front()
                    {
                        masks.remove(&old);
                    }
                    masks.insert(block.id, group.iter().map(Option::is_some).collect());
                    fifo.push_back(block.id);
                }
                cache.push_back((block.id, group));
                cache.len() - 1
            };
            if let Some((row, t)) = cache[position].1[index].take() {
                if !self.push(row, t, f) {
                    break;
                }
                if self.rows.len() == 1 || self.rows.len().is_multiple_of(20) {
                    progress(scanned, &self.rows)?;
                }
            }
        }
        Ok(())
    }

    fn derived(
        &mut self,
        db: &Connection,
        f: &Filter,
        after: i64,
        progress: &mut Progress,
    ) -> Result<()> {
        let cursor = if after == 0 {
            None
        } else {
            Some((event(db, after, f)?.1, after))
        };
        // Derived clocks cannot use timeline_order. Retain at most one page of coordinates.
        let mut heap = BinaryHeap::new();
        walk(db, f, 0, Some(&f.keys()), |block, selected| {
            progress(block.first - 1, &self.rows)?;
            for (i, item) in selected.into_iter().enumerate() {
                if let Some((_, t)) = item {
                    let id = block.first + i as i64;
                    if cursor.is_none_or(|prev| (t, id) > prev) {
                        heap.push((t, id, block.id, i));
                        if heap.len() > self.limit + 1 {
                            heap.pop();
                        }
                    }
                }
            }
            Ok(true)
        })?;
        let mut current = None;
        let mut rows = Vec::new();
        for (t, id, block, index) in heap.into_sorted_vec() {
            if current != Some(block) {
                rows = crate::db::rows(db, block)?;
                current = Some(block);
            }
            let row = rows
                .get_mut(index)
                .filter(|r| r["ID"] == id)
                .context("índice cronológico dañado")?;
            if !self.push(row.take(), t, f) {
                break;
            }
        }
        Ok(())
    }
}

pub fn search(db: &Connection, q: &Value) -> Result<Value> {
    search_progress(db, q, &mut |_, _| Ok(()))
}
pub fn search_progress(db: &Connection, q: &Value, progress: &mut Progress) -> Result<Value> {
    let q = Query::parse(q)?;
    ensure!(
        matches!(q.order.as_str(), "" | "ingest" | "chronological"),
        "orden de registros no válido"
    );
    ensure!(
        (0..=500).contains(&q.limit),
        "la página admite hasta 500 registros"
    );
    ensure!(q.after >= 0, "página de registros no válida");
    let mut page = Page {
        rows: Vec::new(),
        limit: if q.limit == 0 { 100 } else { q.limit as usize },
        size: 0,
        more: false,
    };
    snapshot(db, |db| {
        let f = Filter::new(db, &q.filter)?;
        if q.order == "chronological" {
            if f.custom_clock() {
                page.derived(db, &f, q.after, progress)?;
            } else {
                page.chronological(db, &f, q.after, progress)?;
            }
        } else {
            walk(db, &f, q.after, None, |block, selected| {
                progress(block.first - 1, &page.rows)?;
                for (row, t) in selected.into_iter().flatten() {
                    if !page.push(row, t, &f) {
                        return Ok(false);
                    }
                }
                Ok(true)
            })?;
        }
        Ok(())
    })?;
    Ok(json!({"Rows":page.rows,"More":page.more}))
}
