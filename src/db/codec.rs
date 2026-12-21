use anyhow::{Result, bail, ensure};

pub fn put_size(mut n: usize, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push((n as u8) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let Some((head, rest)) = input.split_at_checked(n) else {
        bail!("columna truncada")
    };
    *input = rest;
    Ok(head)
}

fn uint(input: &mut &[u8], n: usize) -> Result<usize> {
    let bytes = take(input, n)?;
    Ok(bytes.iter().rev().fold(0, |v, &b| (v << 8) + b as usize))
}

pub fn size(input: &mut &[u8]) -> Result<usize> {
    let mut result = 0;
    for shift in (0..35).step_by(7) {
        let b = uint(input, 1)?;
        result |= (b & 127) << shift;
        if b < 128 {
            return Ok(result);
        }
    }
    bail!("tamaño de celda inválido")
}

// S2 extiende el bloque Snappy con copias que reutilizan el último desplazamiento.
pub fn decode(mut input: &[u8]) -> Result<Vec<u8>> {
    let n = size(&mut input)?;
    ensure!(n <= 32 << 20, "columna demasiado grande");
    let mut out = Vec::with_capacity(n);
    let mut offset = 0;
    while !input.is_empty() {
        let tag = uint(&mut input, 1)?;
        let len = match tag & 3 {
            0 => {
                let code = tag >> 2;
                let len = 1 + if code < 60 {
                    code
                } else {
                    uint(&mut input, code - 59)?
                };
                ensure!(len <= n - out.len(), "literal fuera de columna");
                out.extend_from_slice(take(&mut input, len)?);
                continue;
            }
            1 => {
                let distance = ((tag & 224) << 3) + uint(&mut input, 1)?;
                let k = (tag >> 2) & 7;
                if distance != 0 {
                    offset = distance;
                    k + 4
                } else {
                    match k {
                        5 => uint(&mut input, 1)? + 8,
                        6 => uint(&mut input, 2)? + 260,
                        7 => uint(&mut input, 3)? + 65540,
                        _ => k + 4,
                    }
                }
            }
            kind => {
                offset = uint(&mut input, if kind == 2 { 2 } else { 4 })?;
                (tag >> 2) + 1
            }
        };
        ensure!(
            offset > 0 && offset <= out.len() && len <= n - out.len(),
            "referencia de columna inválida"
        );
        let mut left = len;
        while left > 0 {
            let start = out.len() - offset;
            let count = left.min(offset);
            out.extend_from_within(start..start + count);
            left -= count;
        }
    }
    ensure!(out.len() == n, "columna incompleta");
    Ok(out)
}

#[test]
fn s2_and_snappy() {
    assert_eq!(
        decode(&[13, 0, b'x', 1, 1, 21, 0, 0]).unwrap(),
        b"xxxxxxxxxxxxx"
    );
    for bad in [&[1, 1, 0][..], &[0, 0, 0], &[3, 0, 1], &[0x80], &[8, 255]] {
        assert!(decode(bad).is_err());
    }
    let data = b"abcabcdeabcabcde".repeat(8192);
    assert_eq!(
        decode(&snap::raw::Encoder::new().compress_vec(&data).unwrap()).unwrap(),
        data
    );
}
