use std::cmp::Ordering;
// Compare decimal strings exactly, including counters beyond 2^53 and uint64.
#[derive(Eq, PartialEq)]
pub(super) struct Decimal<'a> {
    negative: bool,
    integer: &'a str,
    fraction: &'a str,
}

impl<'a> Decimal<'a> {
    pub(super) fn parse(value: &'a str) -> Option<Self> {
        if value.len() > 64 {
            return None;
        }
        let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
        let (whole, fraction) = match digits.split_once('.') {
            Some((_, "")) => return None,
            Some(parts) => parts,
            None => (digits, ""),
        };
        if whole.is_empty()
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let integer = whole.trim_start_matches('0');
        let fraction = fraction.trim_end_matches('0');
        Some(Self {
            negative: value.starts_with('-') && !(integer.is_empty() && fraction.is_empty()),
            integer,
            fraction,
        })
    }
}
impl Ord for Decimal<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        other.negative.cmp(&self.negative).then_with(|| {
            let cmp = (self.integer.len(), self.integer, self.fraction).cmp(&(
                other.integer.len(),
                other.integer,
                other.fraction,
            ));
            if self.negative { cmp.reverse() } else { cmp }
        })
    }
}
impl PartialOrd for Decimal<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(super) fn zone_seconds(zone: &str) -> Option<i64> {
    let z = zone.as_bytes();
    if z.len() != 6
        || !matches!(z[0], b'+' | b'-')
        || z[3] != b':'
        || !z[1..3].iter().chain(&z[4..]).all(u8::is_ascii_digit)
    {
        return None;
    }
    let hour = i64::from((z[1] - b'0') * 10 + z[2] - b'0');
    let minute = i64::from((z[4] - b'0') * 10 + z[5] - b'0');
    if minute >= 60 || hour > 14 || hour == 14 && minute != 0 {
        return None;
    }
    Some((if z[0] == b'-' { -1 } else { 1 }) * (hour * 3600 + minute * 60))
}

pub(super) fn session_id(fields: &serde_json::Value) -> &str {
    [
        "sessionid",
        "session_id",
        "Session ID",
        "connid",
        "con_id",
        "connection_id",
    ]
    .iter()
    .find_map(|k| fields[k].as_str().filter(|v| !v.is_empty()))
    .unwrap_or_default()
}
