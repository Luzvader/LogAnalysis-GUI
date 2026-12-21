//! Streaming parsers. Keep the original text and field names alongside derived aliases.
use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read};

macro_rules! re {
    ($pattern:literal) => {{
        static RE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($pattern).expect("expresión constante"));
        (&*RE)
    }};
}

mod archive;
mod fields;
mod json;
mod message;
mod pan;
mod table;
mod workbook;
mod xml;

pub use archive::{check_zip_count, read};
pub use fields::{fold, pan_time, timestamp_with_zone};
pub use message::asa_connection;
pub use pan::pan_aliases;

const MAX_SIZE: usize = 16 << 20;
const MAX_FIELDS: usize = 4096;
type Fields = HashMap<String, String>;
type Emit<'a> = dyn FnMut(Event) -> Result<()> + 'a;
type EmitMember<'a> = dyn FnMut(&str, Event) -> Result<()> + 'a;

#[derive(Debug, Default)]
pub struct Event {
    pub line: i64,
    pub raw: String,
    pub vendor: String,
    pub fields: Fields,
}

impl Event {
    fn send(mut self, emit: &mut Emit) -> Result<()> {
        ensure!(!self.raw.contains('\0'), "datos binarios no reconocidos");
        fields::normalize(&mut self);
        emit(self)
    }
}

fn add(f: &mut Fields, key: &str, v: &str) -> Result<()> {
    ensure!(
        f.len() < MAX_FIELDS && key.len() <= 4096,
        "más de 4096 campos o nombre de campo demasiado largo"
    );
    let mut name = key.to_owned();
    if f.contains_key(key) {
        name = format!("{key}.2");
        let mut next = f.len() + 1;
        while f.contains_key(&name) {
            name = format!("{key}.{next}");
            next += 1;
        }
    }
    f.insert(name, v.into());
    Ok(())
}

struct Utf16<'a> {
    src: BufReader<&'a mut dyn Read>,
    decode: fn([u8; 2]) -> u16,
}

impl Utf16<'_> {
    fn unit(&mut self) -> io::Result<u16> {
        let mut b = [0; 2];
        self.src.read_exact(&mut b)?;
        Ok((self.decode)(b))
    }
}

impl Read for Utf16<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n + 4 <= buf.len() && !self.src.fill_buf()?.is_empty() {
            let a = self.unit()?;
            let mut units = [a, 0];
            if (0xd800..=0xdbff).contains(&a) {
                units[1] = self.unit()?;
            }
            let ch = char::decode_utf16(units)
                .next()
                .expect("dos unidades")
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "UTF-16 no válido"))?;
            n += ch.encode_utf8(&mut buf[n..]).len();
        }
        Ok(n)
    }
}

fn parse(src: &mut dyn Read, emit: &mut Emit) -> Result<()> {
    // Short reads are legal even for the first bytes of a compressed stream.
    let mut head = Vec::new();
    (&mut *src).take(16).read_to_end(&mut head)?;
    let mut prefixed = head.as_slice().chain(src);
    let mut reader = BufReader::with_capacity(64 << 10, &mut prefixed as &mut dyn Read);
    let prefix = reader.fill_buf()?;
    if prefix.starts_with(&[0xef, 0xbb, 0xbf]) {
        reader.consume(3);
    } else if prefix.starts_with(&[0xff, 0xfe]) || prefix.starts_with(&[0xfe, 0xff]) {
        let decode = if prefix[0] == 0xff {
            u16::from_le_bytes
        } else {
            u16::from_be_bytes
        };
        reader.consume(2);
        return parse_text(
            &mut BufReader::with_capacity(
                64 << 10,
                Utf16 {
                    src: reader,
                    decode,
                },
            ),
            emit,
        );
    }
    parse_text(&mut reader, emit)
}

fn parse_text(input: &mut dyn BufRead, emit: &mut Emit) -> Result<()> {
    let start = input.fill_buf()?.trim_ascii_start();
    if start.len() >= 2 && start[0] == b'<' && !start[1].is_ascii_digit() {
        return xml::parse(input, emit);
    }
    if start.starts_with(b"{")
        || start
            .strip_prefix(b"[")
            .is_some_and(|s| matches!(s.trim_ascii_start().first(), None | Some(b'{' | b']')))
    {
        return json::parse(input, 1, emit);
    }
    let mut table = Text::default();
    let mut line = 0;
    loop {
        let at = line + 1;
        let mut raw = Vec::new();
        let mut quoted = false;
        loop {
            let done = raw.len();
            let n = (&mut *input)
                .take((MAX_SIZE + 3 - done) as u64)
                .read_until(b'\n', &mut raw)?;
            if n == 0 {
                if raw.is_empty() {
                    return Ok(());
                }
                bail!("línea {at}: comillas CSV sin cerrar");
            }
            line += 1;
            ensure!(raw.len() <= MAX_SIZE + 2, "línea {at}: CSV supera 16 MiB");
            if table.multiline() && raw[done..].iter().filter(|&&b| b == b'"').count() % 2 == 1 {
                quoted = !quoted;
            }
            if !quoted {
                break;
            }
        }
        if raw.last() == Some(&b'\n') {
            raw.pop();
        }
        if raw.last() == Some(&b'\r') {
            raw.pop();
        }
        let text = String::from_utf8(raw)
            .with_context(|| format!("línea {at}: se requiere UTF-8 o UTF-16 con BOM"))?;
        table
            .row(at, text, emit)
            .with_context(|| format!("línea {at}"))?;
    }
}

#[derive(Default)]
struct Text {
    table: Option<table::Table>,
}

impl Text {
    fn multiline(&self) -> bool {
        self.table
            .as_ref()
            .is_some_and(|t| !matches!(t.sep, 0 | b' '))
    }
    fn row(&mut self, line: i64, raw: String, emit: &mut Emit) -> Result<()> {
        ensure!(raw.len() <= MAX_SIZE, "registro de más de 16 MiB");
        if raw.trim().is_empty() {
            return Ok(());
        }
        if let Some(keys) = raw.strip_prefix("#Fields:") {
            let t = table::Table::fields(keys);
            ensure!(t.count() <= MAX_FIELDS, "demasiadas columnas");
            self.table = Some(t);
            return Ok(());
        }
        if raw.starts_with('#')
            && (self.table.as_ref().is_some_and(|t| t.sep == b' ')
                || self.table.is_none()
                    && ["#Software:", "#Version:", "#Time Format:"]
                        .iter()
                        .any(|k| raw.starts_with(k)))
        {
            return Ok(());
        }
        let first = self.table.is_none();
        let table = self.table.get_or_insert_with(|| table::Table::header(&raw));
        if first && table.sep != 0 {
            ensure!(table.count() <= MAX_FIELDS, "demasiadas columnas");
            return Ok(());
        }
        if table.sep == 0 && raw.trim_start().starts_with('{') {
            return json::parse(&mut raw.as_bytes(), line, emit);
        }
        let mut e = Event {
            raw,
            line,
            ..Event::default()
        };
        if table.sep == 0 {
            message::parse(&mut e)?;
        } else {
            table.parse(&mut e)?;
        }
        e.send(emit)
    }
}

#[cfg(test)]
mod tests;
