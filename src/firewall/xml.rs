use super::{Emit, Event, MAX_SIZE, add};
use anyhow::{Context, Result, bail, ensure};
use quick_xml::{Reader, XmlVersion, events::Event as Token};
use std::io::{self, BufRead, BufReader, Read};

pub(super) enum Node {
    Start(String, Vec<(String, String)>),
    Text(String),
    End(String),
    Other,
}

// Retain the exact source span of a token, including quotes, namespace
// prefixes and entity spelling. The decoder may already have read ahead.
struct Capture<'a> {
    src: &'a mut dyn BufRead,
    data: Vec<u8>,
    start: usize,
    limit: usize,
}

impl Read for Capture<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.limit + 1 - (self.data.len() - self.start);
        if available == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "token XML demasiado grande",
            ));
        }
        let n = buf.len().min(available);
        let got = self.src.read(&mut buf[..n])?;
        self.data.extend_from_slice(&buf[..got]);
        Ok(got)
    }
}

pub(super) fn walk(
    input: &mut dyn BufRead,
    root: Option<&str>,
    mut visit: impl FnMut(Node, &str, i64) -> Result<()>,
) -> Result<()> {
    let limit = if root.is_some() { 1 << 20 } else { MAX_SIZE };
    let capture = Capture {
        src: input,
        data: Vec::new(),
        start: 0,
        limit,
    };
    let mut reader = Reader::from_reader(BufReader::new(capture));
    reader.config_mut().expand_empty_elements = true;
    let mut buf = Vec::new();
    let mut line = 1;
    let mut depth = 0;
    let mut seen = false;
    loop {
        buf.clear();
        let pos = reader.buffer_position();
        let token = reader.read_event_into(&mut buf)?;
        let size = (reader.buffer_position() - pos) as usize;
        ensure!(size <= limit, "línea {line}: token XML demasiado grande");
        let captured = reader.get_mut().get_mut();
        let raw = std::str::from_utf8(
            captured
                .data
                .get(captured.start..captured.start + size)
                .context("posición XML inválida")?,
        )?;
        let node = match token {
            Token::Start(el) => {
                let name = el.local_name().as_ref().to_owned();
                if let Some(expected) = root
                    && depth == 0
                {
                    ensure!(!seen && name == expected, "raíz XLSX incorrecta");
                }
                seen = true;
                depth += 1;
                ensure!(depth <= 64, "XML demasiado anidado");
                let mut attrs = Vec::new();
                for a in el.attributes() {
                    let a = a?;
                    ensure!(attrs.len() < 4096, "demasiados atributos XML");
                    attrs.push((
                        a.key.local_name().as_ref().to_owned(),
                        a.normalized_value(XmlVersion::Implicit1_0)?.into_owned(),
                    ));
                }
                Node::Start(name, attrs)
            }
            Token::End(el) => {
                ensure!(depth > 0, "cierre XML inesperado");
                depth -= 1;
                Node::End(el.local_name().as_ref().to_owned())
            }
            Token::Text(t) => Node::Text(t.xml10_content().into_owned()),
            Token::CData(t) => Node::Text(t.xml10_content().into_owned()),
            Token::GeneralRef(_) => Node::Text(quick_xml::escape::unescape(raw)?.into_owned()),
            Token::Decl(d) => {
                if let Some(encoding) = d.encoding() {
                    let charset = encoding?.to_ascii_lowercase();
                    ensure!(
                        matches!(
                            charset.as_str(),
                            "utf-8" | "utf-16" | "utf-16le" | "utf-16be"
                        ),
                        "codificación XML desconocida"
                    );
                }
                Node::Other
            }
            Token::Eof => {
                ensure!(seen && depth == 0, "XML incompleto");
                return Ok(());
            }
            Token::DocType(_) => bail!("DTD no admitido"),
            _ => Node::Other,
        };
        visit(node, raw, line)?;
        line += raw.bytes().filter(|b| *b == b'\n').count() as i64;
        captured.start += size;
        if captured.start >= 64 << 10 {
            captured.data.drain(..captured.start);
            captured.start = 0;
        }
    }
}

pub(super) fn parse(input: &mut dyn BufRead, emit: &mut Emit) -> Result<()> {
    let mut tags = Vec::new();
    let mut value = String::new();
    let mut event = Event::default();
    let mut count = 0;
    walk(input, None, |node, raw, line| {
        if tags.is_empty() {
            if !matches!(&node, Node::Start(name,_) if matches!(name.to_ascii_lowercase().as_str(),"entry"|"row"|"event"|"record"|"logentry"|"logrecord"))
            {
                return Ok(());
            }
            event.line = line;
        }
        ensure!(
            event.raw.len() + raw.len() <= MAX_SIZE,
            "línea {line}: XML supera 16 MiB"
        );
        event.raw.push_str(raw);
        match node {
            Node::Start(mut name, attrs) => {
                for (key, v) in attrs {
                    if key.eq_ignore_ascii_case("name") && matches!(name.as_str(), "field" | "Data")
                    {
                        name = v;
                        continue;
                    }
                    let k = if tags.is_empty() {
                        key
                    } else {
                        format!("{name}.{key}")
                    };
                    add(&mut event.fields, &k, &v)?;
                }
                tags.push(name);
                value.clear();
            }
            Node::Text(t) => value.push_str(&t),
            Node::End(_) => {
                let key = tags.pop().context("cierre XML sin apertura")?;
                if !value.trim().is_empty() {
                    add(&mut event.fields, &key, value.trim())?;
                }
                value.clear();
                if tags.is_empty() {
                    std::mem::take(&mut event).send(emit)?;
                    count += 1;
                }
            }
            Node::Other => {}
        }
        Ok(())
    })?;
    ensure!(count > 0, "XML sin eventos entry, row, event o record");
    Ok(())
}
