use super::{EmitMember, parse, workbook};
use anyhow::{Context, Result, bail, ensure};
use flate2::read::MultiGzDecoder;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use zip::ZipArchive;

const MAX_BYTES: u64 = 256 << 30;
const MAX_ENTRIES: usize = 10_000;

pub fn read(path: &Path, name: &str, emit: &mut EmitMember) -> Result<()> {
    let mut file = File::open(path)?;
    let mut sig = Vec::new();
    (&mut file).take(8).read_to_end(&mut sig)?;
    file.rewind()?;
    match sig.as_slice() {
        [0x1f, 0x8b, ..] => member(&mut MultiGzDecoder::new(file), "", None, emit)
            .context("GZip dañado o no compatible"),
        [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] => {
            read_zip(file, emit).context("ZIP/XLSX dañado o no compatible")
        }
        [b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, ..] => {
            read_7z(file, emit).context("7z dañado o no compatible")
        }
        [b'R', b'a', b'r', b'!', 0x1a, 7, 0, ..] | [b'R', b'a', b'r', b'!', 0x1a, 7, 1, 0] => {
            read_rar(file, emit).context("RAR dañado o no compatible")
        }
        _ => {
            if matches!(
                name.rsplit_once('.')
                    .map(|(_, x)| x.to_ascii_lowercase())
                    .as_deref(),
                Some("zip" | "xlsx" | "7z" | "7zip" | "rar" | "gz" | "gzip")
            ) {
                bail!("firma del archivo comprimido ausente o no compatible");
            }
            parse(&mut file, &mut |event| emit("", event))
        }
    }
}

fn member(
    reader: &mut dyn Read,
    name: &str,
    size: Option<u64>,
    emit: &mut EmitMember,
) -> Result<()> {
    ensure!(
        name.len() <= 8192 && !name.contains('\0') && (size.is_none() || !name.is_empty()),
        "nombre de entrada inválido"
    );
    let max = size.unwrap_or(MAX_BYTES);
    ensure!(max <= MAX_BYTES, "el tamaño expandido supera 256 GiB");
    let mut input = reader.take(max + 1);
    parse(&mut input, &mut |e| emit(name, e)).with_context(|| format!("entrada {name:?}"))?;
    // Drain every decoder to its CRC trailer even if the parser stopped at a closing tag.
    io::copy(&mut input, &mut io::sink())?;
    ensure!(
        input.limit() != 0 && (size.is_none() || input.limit() == 1),
        "tamaño incorrecto en la entrada {name:?}"
    );
    Ok(())
}

// The zip crate indexes entries by name. Compare against the directory's
// declared count so a repeated member can never silently hide another one.
pub fn check_zip_count(file: &mut File) -> Result<usize> {
    let len = file.metadata()?.len();
    let start = len.saturating_sub(65535 + 22 + 20);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)?;
    let pos = tail
        .windows(22)
        .enumerate()
        .rev()
        .find_map(|(i, w)| {
            (w.starts_with(b"PK\x05\x06")
                && i + 22 + usize::from(u16::from_le_bytes([w[20], w[21]])) == tail.len())
            .then_some(i)
        })
        .context("directorio ZIP incompleto")?;
    let eocd = &tail[pos..];
    ensure!(
        eocd[8..10] == eocd[10..12],
        "ZIP de varios volúmenes no admitido"
    );
    let mut count = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
    if pos >= 20 && tail[pos - 20..].starts_with(b"PK\x06\x07") {
        let offset = u64::from_le_bytes(tail[pos - 12..pos - 4].try_into()?);
        file.seek(SeekFrom::Start(offset))?;
        let mut footer = [0; 32];
        file.read_exact(&mut footer)?;
        ensure!(
            footer.starts_with(b"PK\x06\x06"),
            "directorio ZIP64 inválido"
        );
        count = u64::from_le_bytes(footer[24..32].try_into()?);
    }
    file.rewind()?;
    Ok(usize::try_from(count)?)
}

fn read_zip(mut file: File, emit: &mut EmitMember) -> Result<()> {
    let count = check_zip_count(&mut file)?;
    ensure!(count <= MAX_ENTRIES, "el archivo supera 10 000 entradas");
    let mut zip = ZipArchive::new(file)?;
    ensure!(count == zip.len(), "entradas ZIP duplicadas");
    let mut remaining = MAX_BYTES;
    for i in 0..zip.len() {
        let entry = zip.by_index_raw(i)?;
        remaining = remaining
            .checked_sub(entry.size())
            .context("el tamaño expandido supera 256 GiB")?;
    }
    if zip.index_for_name("xl/workbook.xml").is_some() {
        ensure!(
            MAX_BYTES - remaining <= 8 << 30,
            "XLSX de más de 8 GiB descomprimidos"
        );
        return workbook::parse(&mut zip, emit);
    }
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        ensure!(!entry.is_symlink(), "enlace ZIP no admitido");
        let name = entry.name().to_owned();
        ensure!(
            name != "manifest.json",
            "usa Importar caso para los paquetes de casos"
        );
        let size = entry.size();
        member(&mut entry, &name, Some(size), emit)?;
    }
    Ok(())
}

fn read_7z(file: File, emit: &mut EmitMember) -> Result<()> {
    use sevenz_rust2::{ArchiveReader, Password};
    let mut archive = ArchiveReader::new_with_memory_limit(file, Password::empty(), 256 << 10)?;
    ensure!(
        archive.archive().files.len() <= MAX_ENTRIES,
        "el archivo supera 10 000 entradas"
    );
    let mut remaining = MAX_BYTES;
    for entry in &archive.archive().files {
        remaining = remaining
            .checked_sub(entry.size())
            .context("el tamaño expandido supera 256 GiB")?;
        let mode = (entry.windows_attributes() >> 16) & 0xf000;
        ensure!(
            !entry.is_anti_item() && (entry.is_directory() || matches!(mode, 0 | 0x8000)),
            "tipo de entrada 7z no admitido"
        );
    }
    archive.for_each_entries(|entry, reader| {
        if !entry.is_directory() {
            member(reader, entry.name(), Some(entry.size()), emit)
                .map_err(|e| sevenz_rust2::Error::Other(format!("{e:#}").into()))?;
        }
        Ok(true)
    })?;
    Ok(())
}

fn read_rar(file: File, emit: &mut EmitMember) -> Result<()> {
    let mut limits = rar_reader::Limits::default();
    limits.max_entries = MAX_ENTRIES as u32;
    limits.max_entry_size = MAX_BYTES;
    limits.max_total_size = MAX_BYTES;
    limits.max_memory = 256 << 20;
    let mut archive = rar_reader::Archive::with_limits(file, limits)?;
    for index in 0..archive.entries().len() {
        let entry = &archive.entries()[index];
        ensure!(
            !entry.encrypted,
            "no se admiten archivos protegidos con contraseña"
        );
        if entry.is_dir() {
            continue;
        }
        ensure!(entry.is_file(), "tipo de entrada RAR no admitido");
        let name = entry.name.clone();
        let size = entry.size;
        // The RAR decoder writes to a sink. A bounded pipe lets the parser read
        // in parallel without materializing members or trusting their paths.
        std::thread::scope(|s| -> Result<()> {
            let (mut reader, mut writer) = io::pipe()?;
            let decoder = &mut archive;
            let worker = s.spawn(move || decoder.extract(index, &mut writer));
            let result = member(&mut reader, &name, Some(size), emit);
            drop(reader);
            let extracted = worker
                .join()
                .map_err(|_| anyhow::anyhow!("fallo al leer RAR"))?;
            result?;
            extracted?;
            Ok(())
        })?;
    }
    Ok(())
}
