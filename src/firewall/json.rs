//! Keep exact JSON slices for evidence, including duplicate keys and long IDs.
//! Only individual scalar tokens pass through serde, never the entire envelope.
use super::{Emit, Event, Fields, MAX_SIZE, add};
use anyhow::{Context, Result, bail, ensure};
use std::io::BufRead;

struct Cursor<'a> {
    input: &'a mut dyn BufRead,
    line: i64,
    raw: Vec<u8>,
}

impl Cursor<'_> {
    fn peek(&mut self) -> Result<Option<u8>> {
        Ok(self.input.fill_buf()?.first().copied())
    }

    fn next(&mut self) -> Result<u8> {
        let c = self.peek()?.context("JSON incompleto")?;
        self.input.consume(1);
        ensure!(self.raw.len() < MAX_SIZE, "JSON supera 16 MiB");
        self.raw.push(c);
        self.line += i64::from(c == b'\n');
        Ok(c)
    }

    fn token(&mut self) -> Result<Option<u8>> {
        while matches!(self.peek()?, Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.next()?;
        }
        self.peek()
    }

    fn expect(&mut self, c: u8) -> Result<()> {
        ensure!(
            self.token()? == Some(c),
            "se esperaba '{}' en JSON",
            c as char
        );
        self.next()?;
        Ok(())
    }

    fn string(&mut self) -> Result<String> {
        let start = self.raw.len();
        ensure!(self.next()? == b'"', "se esperaba una cadena JSON");
        loop {
            match self.next()? {
                b'\\' => {
                    self.next()?;
                }
                b'"' => break,
                _ => {}
            }
        }
        Ok(serde_json::from_slice(&self.raw[start..])?)
    }

    fn array(&mut self, emit: &mut Emit) -> Result<()> {
        self.expect(b'[')?;
        self.raw.clear();
        if self.token()? != Some(b']') {
            loop {
                self.object(false, emit)?;
                if self.token()? == Some(b']') {
                    break;
                }
                self.expect(b',')?;
            }
        }
        self.expect(b']')?;
        self.raw.clear();
        Ok(())
    }

    fn object(&mut self, top: bool, emit: &mut Emit) -> Result<()> {
        ensure!(self.token()? == Some(b'{'), "se esperaba un objeto JSON");
        self.raw.clear();
        let mut event = Event {
            line: self.line,
            ..Event::default()
        };
        let mut envelope = false;
        self.value("", 0, &mut event.fields, top, &mut envelope, emit)?;
        if !envelope {
            event.raw = String::from_utf8(std::mem::take(&mut self.raw))?;
            event.send(emit)?;
        } else {
            self.raw.clear();
        }
        Ok(())
    }

    fn value(
        &mut self,
        key: &str,
        depth: usize,
        f: &mut Fields,
        top: bool,
        envelope: &mut bool,
        emit: &mut Emit,
    ) -> Result<()> {
        ensure!(depth <= 64 && key.len() <= 4096, "JSON demasiado anidado");
        let c = self.token()?.context("falta un valor JSON")?;
        if c == b'[' && top && depth == 1 && matches!(key, "logs" | "events" | "records") {
            *envelope = true;
            return self.array(emit);
        }
        match c {
            b'{' | b'[' => {
                let end = if c == b'{' { b'}' } else { b']' };
                self.next()?;
                if self.token()? != Some(end) {
                    let mut i = 0;
                    loop {
                        self.token()?;
                        let sub = if c == b'{' {
                            let name = self.string()?;
                            self.expect(b':')?;
                            if depth == 0 {
                                name
                            } else {
                                format!("{key}.{name}")
                            }
                        } else {
                            format!("{key}[{i}]")
                        };
                        self.value(&sub, depth + 1, f, top, envelope, emit)?;
                        if self.token()? == Some(end) {
                            break;
                        }
                        self.expect(b',')?;
                        i += 1;
                    }
                }
                self.expect(end)?;
            }
            b'"' => add(f, key, &self.string()?)?,
            b'n' | b'f' | b't' | b'-' | b'0'..=b'9' => {
                let start = self.raw.len();
                while self.peek()?.is_some_and(|b| {
                    !matches!(b, b',' | b'}' | b']' | b' ' | b'\r' | b'\n' | b'\t')
                }) {
                    self.next()?;
                }
                let raw = &self.raw[start..];
                serde_json::from_slice::<serde::de::IgnoredAny>(raw)?;
                add(f, key, std::str::from_utf8(raw)?)?;
            }
            _ => bail!("valor JSON inválido"),
        }
        Ok(())
    }

    fn records(&mut self, emit: &mut Emit) -> Result<()> {
        while let Some(c) = self.token()? {
            if c == b'[' {
                self.array(emit)?;
            } else {
                self.object(true, emit)?;
            }
        }
        Ok(())
    }
}

pub(super) fn parse(input: &mut dyn BufRead, line: i64, emit: &mut Emit) -> Result<()> {
    let mut cursor = Cursor {
        input,
        line,
        raw: Vec::new(),
    };
    cursor
        .records(emit)
        .with_context(|| format!("línea {}", cursor.line))
}
