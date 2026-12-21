use super::*;
use crate::{db::event_time, firewall::timestamp_with_zone};

impl Filter {
    pub fn validate_clock(&self) -> Result<()> {
        ensure!(
            matches!(
                self.time_field.as_str(),
                "" | "generated" | "start" | "end" | "received"
            ),
            "campo temporal no válido"
        );
        if !self.zone.is_empty() {
            ensure!(
                input::zone_seconds(&self.zone).is_some(),
                "zona horaria no válida"
            );
        }
        let valid = |from: i64, to: i64| {
            const RANGE: std::ops::RangeInclusive<i64> = -62135596800..=253402300799;
            RANGE.contains(&from) && RANGE.contains(&to) && (from == 0 || to == 0 || from <= to)
        };
        ensure!(
            valid(self.from, self.to) && !(self.exclusive && self.to != 0 && self.to == self.from),
            "revisa el intervalo temporal"
        );
        ensure!(
            self.offsets.len() <= 64,
            "se admiten hasta 64 tramos de reloj"
        );
        for (i, o) in self.offsets.iter().enumerate() {
            ensure!(
                filter::valid_source(&o.source)
                    && valid(o.from, o.to)
                    && (o.to == 0 || o.from != o.to)
                    && (-86400..=86400).contains(&o.seconds),
                "revisa la fuente, el tramo y la corrección (hasta 86400 s)"
            );
            ensure!(
                !self.offsets[..i].iter().any(|a| a.source == o.source
                    && (o.from == 0 || a.to == 0 || o.from < a.to)
                    && (a.from == 0 || o.to == 0 || a.from < o.to)),
                "los tramos de una fuente no pueden solaparse"
            );
        }
        Ok(())
    }

    pub fn custom_clock(&self) -> bool {
        !self.time_field.is_empty() || !self.offsets.is_empty()
    }

    pub fn time(&self, row: &Value, indexed: Time) -> Time {
        let (mut sec, nano) = if self.time_field.is_empty() {
            indexed
        } else {
            selected_clock(&row["Fields"], &self.time_field).unwrap_or((UNDATED, 0))
        };
        if sec != UNDATED
            && let Some(o) = self.offsets.iter().find(|o| {
                row["Source"] == o.source
                    && (o.from == 0 || sec >= o.from)
                    && (o.to == 0 || sec < o.to)
            })
        {
            sec += o.seconds;
        }
        (sec, nano)
    }

    pub fn decorate(&self, row: &mut Value, sec: i64) {
        if sec == UNDATED {
            row["Undated"] = true.into();
        } else if self.custom_clock() || !self.zone.is_empty() {
            row["SelectedTime"] = sec.into();
        }
    }
}

fn selected_clock(fields: &Value, clock: &str) -> Option<Time> {
    let stamp = text(fields, "timestamp");
    let generated = first(
        fields,
        &[
            "time_generated",
            "Time Generated",
            "Generated Time",
            "generated_time",
        ],
    );
    let pan = fields["vendor"] == "Palo Alto";
    let raw = match clock {
        "generated" => {
            let native = first(fields, &["eventtime", "FTNTFGTeventtime"]);
            if !generated.is_empty() {
                if pan {
                    return event_time(stamp);
                }
                generated
            } else if !native.is_empty() {
                native
            } else if !text(fields, "date").is_empty() && !text(fields, "time").is_empty()
                || fields["vendor"] == "Sophos"
            {
                return event_time(stamp);
            } else {
                return None;
            }
        }
        "received" => first(
            fields,
            &[
                "receive_time",
                "Receive Time",
                "received",
                "receivetime",
                "rt",
            ],
        ),
        "end" => {
            let end = first(fields, &["end", "end_time", "endtime", "End Time"]);
            if end.is_empty() && phase(fields) == "end" {
                return event_time(stamp);
            }
            end
        }
        "start" => {
            let start = first(fields, &["start", "start_time", "starttime", "Start Time"]);
            if start.is_empty() {
                match phase(fields) {
                    "start" => return event_time(stamp),
                    "end" => {
                        let duration =
                            first(fields, &["duration", "elapsed", "Elapsed Time (sec)"])
                                .parse::<u32>()
                                .ok()?;
                        let (sec, nano) = event_time(stamp)?;
                        return Some((sec - duration as i64, nano));
                    }
                    _ => return None,
                }
            }
            start
        }
        _ => return event_time(stamp),
    };
    if raw.is_empty() {
        return None;
    }
    let zoned = timestamp_with_zone(raw, first(fields, &["tz", "timezone", "Time Zone"]));
    let (mut sec, nano) = event_time(&zoned.replace('/', "-"))?;
    // PAN start and receive times can omit the generation clock's UTC offset.
    if pan
        && timestamp_with_zone(&zoned, "Z") != zoned
        && let Some((utc, _)) = event_time(stamp)
    {
        let generated = generated.replace('/', "-");
        let local = chrono::DateTime::parse_from_rfc3339(&generated)
            .map(|t| t.naive_local().and_utc().timestamp())
            .ok()
            .or_else(|| event_time(&generated).map(|p| p.0));
        if let Some(local) = local {
            let delta = utc - local;
            if (-50400..=50400).contains(&delta) && delta % 60 == 0 {
                sec += delta;
            }
        }
    }
    Some((sec, nano))
}
