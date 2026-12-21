use super::{
    EmitMember, MAX_FIELDS, MAX_SIZE, Text,
    xml::{self, Node},
};
use anyhow::{Context, Result, ensure};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read};
use zip::ZipArchive;

const BOOK_BYTES: u64 = 8 << 30;
type Attrs = [(String, String)];

fn attr<'a>(attrs: &'a Attrs, name: &str) -> &'a str {
    attrs.iter().find(|(k, _)| k == name).map_or("", |(_, v)| v)
}

fn part(
    zip: &mut ZipArchive<File>,
    path: &str,
    root: &str,
    limit: u64,
    mut visit: impl FnMut(Node, usize) -> Result<()>,
) -> Result<()> {
    let entry = zip.by_name(path)?;
    let size = entry.size();
    ensure!(size <= limit, "parte XLSX demasiado grande");
    let mut input = BufReader::new(entry.take(size + 1));
    xml::walk(&mut input, Some(root), |node, raw, _| {
        visit(node, raw.len())
    })
    .with_context(|| format!("parte {path}"))?;
    ensure!(
        input.get_ref().limit() == 1,
        "tamaño de parte XLSX inválido"
    );
    Ok(())
}

pub(super) fn parse(zip: &mut ZipArchive<File>, emit: &mut EmitMember) -> Result<()> {
    let mut sheets = Vec::new();
    part(zip, "xl/workbook.xml", "workbook", 2 << 20, |node, _| {
        if let Node::Start(name, a) = node
            && name == "sheet"
        {
            ensure!(sheets.len() < 128, "demasiadas hojas en XLSX");
            sheets.push((attr(&a, "name").to_owned(), attr(&a, "id").to_owned()));
        }
        Ok(())
    })?;
    ensure!(!sheets.is_empty(), "se requiere al menos una hoja en XLSX");
    let mut links = HashMap::new();
    part(
        zip,
        "xl/_rels/workbook.xml.rels",
        "Relationships",
        2 << 20,
        |node, _| {
            if let Node::Start(name, a) = node
                && name == "Relationship"
                && matches!(attr(&a, "TargetMode"), "" | "Internal")
            {
                let id = attr(&a, "Id");
                let target = attr(&a, "Target");
                let path = target
                    .strip_prefix('/')
                    .map_or_else(|| format!("xl/{target}"), str::to_owned);
                ensure!(
                    !id.is_empty() && links.insert(id.to_owned(), path).is_none(),
                    "relación XLSX vacía o duplicada"
                );
            }
            Ok(())
        },
    )?;
    let mut shared = Vec::new();
    if zip.index_for_name("xl/sharedStrings.xml").is_some() {
        let mut item = None;
        let mut text = false;
        part(zip, "xl/sharedStrings.xml", "sst", 128 << 20, |node, _| {
            match node {
                Node::Start(k, _) if k == "si" => {
                    ensure!(
                        item.is_none() && shared.len() < 1 << 20,
                        "tabla de cadenas XLSX inválida"
                    );
                    item = Some(String::new());
                }
                Node::Start(k, _) if k == "t" => text = true,
                Node::Text(s) if text => {
                    if let Some(value) = &mut item {
                        ensure!(
                            value.len() + s.len() <= 1 << 20,
                            "cadena XLSX de más de 1 MiB"
                        );
                        value.push_str(&s);
                    }
                }
                Node::End(k) if k == "t" => text = false,
                Node::End(k) if k == "si" => {
                    shared.push(item.take().context("cadena XLSX inválida")?)
                }
                _ => {}
            }
            Ok(())
        })?;
    }
    let mut names = HashSet::new();
    let mut paths = HashSet::new();
    let mut budget = BOOK_BYTES;
    for (name, id) in sheets {
        let path = links.get(&id).context("hoja XLSX sin relación interna")?;
        ensure!(
            path.starts_with("xl/worksheets/")
                && !path.contains('\\')
                && !path.split('/').any(|p| matches!(p, "" | "." | ".."))
                && paths.insert(path)
                && !name.trim().is_empty()
                && name.len() <= 255
                && names.insert(name.clone()),
            "hoja XLSX inválida o duplicada"
        );
        sheet(zip, path, &shared, &mut budget, &mut |event| {
            emit(&name, event)
        })
        .with_context(|| format!("hoja {name:?}"))?;
    }
    Ok(())
}

fn column(reference: &str, row: usize) -> Result<usize> {
    let mut n = 0usize;
    for (i, c) in reference.bytes().enumerate() {
        if !c.is_ascii_uppercase() {
            if n > 0 && reference[i..] == row.to_string() {
                return Ok(n - 1);
            }
            break;
        }
        n = n * 26 + usize::from(c - b'A') + 1;
        if n > MAX_FIELDS {
            break;
        }
    }
    anyhow::bail!("celda XLSX inválida o fuera de rango")
}

#[derive(Default)]
struct Cell {
    kind: String,
    text: String,
    in_text: bool,
    has_value: bool,
    formula: bool,
    size: usize,
}

impl Cell {
    fn value(self, shared: &[String]) -> Result<String> {
        if self.formula {
            ensure!(
                self.has_value && (!self.text.is_empty() || self.kind == "str"),
                "fórmula sin resultado guardado"
            );
        }
        if self.kind == "s" {
            let i = self
                .text
                .parse::<usize>()
                .context("referencia XLSX inválida")?;
            return shared
                .get(i)
                .cloned()
                .context("referencia a cadena XLSX inexistente");
        }
        Ok(self.text)
    }
}

fn sheet(
    zip: &mut ZipArchive<File>,
    path: &str,
    shared: &[String],
    budget: &mut u64,
    emit: &mut super::Emit,
) -> Result<()> {
    let mut parser = Text::default();
    let mut table = false;
    let mut row_active = false;
    let mut cell: Option<Cell> = None;
    let mut row = Vec::new();
    let mut number = 0;
    let mut size = 0;
    let mut embedded_lines = 0;
    part(zip, path, "worksheet", BOOK_BYTES, |node, raw_len| {
        if let Some(cell) = &mut cell {
            cell.size += raw_len;
            ensure!(cell.size <= 1 << 20, "celda XLSX de más de 1 MiB");
        }
        match node {
            Node::Start(k, _) if k == "sheetData" => table = true,
            Node::End(k) if k == "sheetData" => table = false,
            Node::Start(k, a) if k == "row" => {
                ensure!(table && !row_active, "fila XLSX fuera de la tabla");
                row_active = true;
                let next = match attr(&a, "r") {
                    "" => number + 1,
                    n => n.parse()?,
                };
                ensure!(
                    next > number && next <= 1 << 20,
                    "fila XLSX fuera de orden o de rango"
                );
                *budget = budget
                    .checked_sub((next - number) as u64)
                    .context("el CSV del libro supera 8 GiB")?;
                number = next;
                row.clear();
                size = 0;
            }
            Node::Start(k, a) if k == "c" => {
                ensure!(row_active && cell.is_none(), "celda XLSX fuera de la fila");
                let col = match attr(&a, "r") {
                    "" => row.len(),
                    r => column(r, number)?,
                };
                ensure!(
                    col >= row.len() && col < MAX_FIELDS,
                    "columnas XLSX duplicadas o fuera de orden o de rango"
                );
                row.resize(col, String::new());
                cell = Some(Cell {
                    kind: attr(&a, "t").to_owned(),
                    size: raw_len,
                    ..Cell::default()
                });
            }
            Node::Start(k, _) => {
                if let Some(c) = &mut cell {
                    if k == "f" {
                        c.formula = true;
                    }
                    if k == "v" {
                        c.has_value = true;
                    }
                    if (k == "t" && c.kind == "inlineStr") || (k == "v" && c.kind != "inlineStr") {
                        c.in_text = true;
                    }
                }
            }
            Node::Text(s) => {
                if let Some(c) = &mut cell
                    && c.in_text
                {
                    c.text.push_str(&s);
                }
            }
            Node::End(k) if k == "t" || k == "v" => {
                if let Some(c) = &mut cell {
                    c.in_text = false;
                }
            }
            Node::End(k) if k == "c" => {
                let value = cell
                    .take()
                    .context("celda XLSX inesperada")?
                    .value(shared)?;
                size += value.len();
                ensure!(size <= MAX_SIZE, "fila XLSX de más de 16 MiB");
                row.push(value);
            }
            Node::End(k) if k == "row" => {
                row_active = false;
                if size > 0 {
                    let mut csv = csv::Writer::from_writer(Vec::new());
                    csv.write_record(&row)?;
                    let mut bytes = csv.into_inner()?;
                    bytes.pop();
                    *budget = budget
                        .checked_sub(bytes.len() as u64)
                        .context("el CSV del libro supera 8 GiB")?;
                    let line = number as i64 + embedded_lines;
                    embedded_lines += bytes.iter().filter(|&&b| b == b'\n').count() as i64;
                    parser.row(line, String::from_utf8(bytes)?, emit)?;
                }
            }
            _ => {}
        }
        Ok(())
    })
}
