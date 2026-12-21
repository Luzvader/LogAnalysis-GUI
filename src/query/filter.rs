use super::input::Decimal;
use super::*;
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;

pub fn block_actions() -> Value {
    json!({
        "Palo Alto":["deny","drop","block","block-ip"],
        "Fortinet":["deny","drop","block","blocked"],
        "Sophos":["deny","denied","drop","dropped","blocked","block"],
        "Cisco":["deny","denied","drop","dropped"],
        "Juniper":["deny","drop","reject"],
        "Check Point":["drop","reject","block"],
        "SonicWall":["deny","drop","reject","block"],
        "WatchGuard":["deny","drop","block"],
        "pfSense":["block","reject"],
        "Netfilter":["drop","reject"],
        "Proxmox":["drop","reject"]
    })
}
static ACTIONS: LazyLock<Value> = LazyLock::new(block_actions);
pub(super) const SESSION_KEYS: &[&str] = &[
    "vendor",
    "type",
    "Type",
    "subtype",
    "Subtype",
    "Threat/Content Type",
    "threat_content_type",
    "action",
    "logid",
    "LogID",
    "Log ID",
    "FTNTFGTlogid",
    "FTNTFGTsubtype",
    "connevent",
    "conn_event",
    "ConnEvent",
    "message_id",
];

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(super) struct Filter {
    pub source: String,
    pub member: String,
    pub rule: String,
    pub marked: bool,
    pub category: String,
    pub from: i64,
    pub to: i64,
    pub exclusive: bool,
    pub time_field: String,
    pub zone: String,
    pub offsets: Vec<Offset>,
    pub correlation: Option<Correlation>,
    pub session: String,
    pending_rule: String,
    text: String,
    blocked: String,
    equals: HashMap<String, String>,
    conditions: Vec<Condition>,
    #[serde(skip)]
    anchor: Option<Flow>,
    #[serde(skip)]
    fold_text: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Offset {
    pub source: String,
    pub from: i64,
    pub to: i64,
    pub seconds: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Condition {
    field: String,
    op: String,
    values: Vec<String>,
}

impl Condition {
    fn validate(&self) -> Result<()> {
        ensure!(
            (1..=4096).contains(&self.field.len()) && (1..=128).contains(&self.values.len()),
            "indica un campo y entre 1 y 128 valores"
        );
        if self.op == "in" {
            ensure!(
                self.values.iter().all(|v| v.len() <= 4096),
                "valor de la lista demasiado largo"
            );
            return Ok(());
        }
        ensure!(
            matches!(
                (self.op.as_str(), self.values.len()),
                ("<" | "<=" | ">" | ">=", 1) | ("between", 2)
            ),
            "comparación no válida"
        );
        let lo = Decimal::parse(&self.values[0]).context("número no válido")?;
        if self.op == "between" {
            ensure!(
                Decimal::parse(&self.values[1]).is_some_and(|hi| hi >= lo),
                "intervalo numérico no válido"
            );
        }
        Ok(())
    }
    fn matches(&self, value: &str) -> bool {
        if self.op == "in" {
            return self.values.iter().any(|v| v == value);
        }
        let (Some(n), Some(lo)) = (Decimal::parse(value), Decimal::parse(&self.values[0])) else {
            return false;
        };
        match self.op.as_str() {
            "<" => n < lo,
            "<=" => n <= lo,
            ">" => n > lo,
            ">=" => n >= lo,
            "between" => n >= lo && Decimal::parse(&self.values[1]).is_some_and(|hi| n <= hi),
            _ => false,
        }
    }
}

pub(super) fn field<'a>(fields: &'a Value, key: &str) -> Option<&'a str> {
    fields[key].as_str().or_else(|| {
        if key.starts_with("field_")
            && fields["vendor"] == "Palo Alto"
            && fields.get("future_use").is_some()
        {
            let name = crate::firewall::pan_aliases()
                .get(fields["type"].as_str()?)?
                .get(key)?;
            return fields[name].as_str();
        }
        None
    })
}
pub(super) fn valid_source(id: &str) -> bool {
    id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}
pub fn validate_filter(filter: &Value) -> Result<()> {
    Filter::parse(filter).map(|_| ())
}
impl Filter {
    fn parse(value: &Value) -> Result<Self> {
        let mut f: Self = decode(value)?;
        ensure!(f.conditions.len() <= 64, "demasiadas comparaciones");
        ensure!(f.equals.len() <= 64, "demasiados campos en la consulta");
        ensure!(
            matches!(
                f.session.as_str(),
                "" | "start" | "interim" | "end" | "unknown"
            ),
            "fase de sesión no válida"
        );
        ensure!(
            matches!(f.blocked.as_str(), "" | "all") || ACTIONS.get(&f.blocked).is_some(),
            "fabricante de bloqueo no válido"
        );
        for condition in &f.conditions {
            condition.validate()?;
        }
        if let Some(c) = &f.correlation {
            ensure!(
                c.origin > 0
                    && c.line > 0
                    && valid_source(&c.source)
                    && (0..=86400).contains(&c.seconds),
                "revisa el evento y el intervalo de correlación (0 a 86400 s)"
            );
        }
        f.validate_clock()?;
        f.text = f.text.to_lowercase();
        f.fold_text = f
            .text
            .bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_lowercase());
        Ok(f)
    }
    pub fn new(db: &Connection, value: &Value) -> Result<Self> {
        let mut f = Self::parse(value)?;
        ensure!(
            f.pending_rule.is_empty(),
            "regla pendiente de ejecución, revisa y ejecuta la regla en Detecciones"
        );
        if !f.rule.is_empty() {
            let stale: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM runs WHERE rule=? AND upto<(SELECT SUM(n) FROM sources))",[&f.rule],|r|r.get(0))?;
            ensure!(
                !stale,
                "hay fuentes nuevas, vuelve a ejecutar la regla en Detecciones"
            );
        }
        if let Some(c) = &f.correlation {
            let (row, t) = event(db, c.origin, &f)?;
            ensure!(
                row["Source"] == c.source && row["Member"] == c.member && row["Line"] == c.line,
                "la fuente, el miembro o la línea de correlación han cambiado"
            );
            f.anchor = Some(Flow::read(&row["Fields"],t,c.nat)
                .filter(|flow| !c.session || !flow.session.is_empty())
                .context("el evento requiere fecha, IP, puertos y, si se solicita, identificador de sesión")?);
        }
        Ok(f)
    }
    pub fn keys(&self) -> HashSet<String> {
        let mut keys = HashSet::new();
        if self.marked || !self.category.is_empty() {
            keys.insert("marks".into());
        }
        if !self.text.is_empty() {
            keys.insert("raw".into());
        }
        for field in self
            .equals
            .keys()
            .chain(self.conditions.iter().map(|c| &c.field))
        {
            keys.insert(format!("f{field}"));
        }
        let mut add = |names: &[&str]| keys.extend(names.iter().map(|k| format!("f{k}")));
        if !self.blocked.is_empty() {
            add(&["vendor", "action"]);
        }
        if !self.session.is_empty() || matches!(self.time_field.as_str(), "start" | "end") {
            add(SESSION_KEYS);
        }
        if !self.time_field.is_empty() {
            add(&[
                "timestamp",
                "vendor",
                "tz",
                "timezone",
                "Time Zone",
                "time_generated",
                "Time Generated",
                "Generated Time",
                "generated_time",
                "date",
                "time",
                "eventtime",
                "FTNTFGTeventtime",
                "receive_time",
                "Receive Time",
                "received",
                "receivetime",
                "rt",
                "start",
                "start_time",
                "starttime",
                "Start Time",
                "end",
                "end_time",
                "endtime",
                "End Time",
                "duration",
                "elapsed",
                "Elapsed Time (sec)",
            ]);
        }
        if let Some(c) = &self.correlation {
            add(&[
                "protocol",
                "sessionid",
                "session_id",
                "Session ID",
                "connid",
                "con_id",
                "connection_id",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
            ]);
            if c.nat {
                add(&[
                    "natsrc",
                    "natdst",
                    "natsport",
                    "natdport",
                    "transip",
                    "transport",
                    "tranip",
                    "tranport",
                    "nat_src_ip",
                    "nat_dst_ip",
                    "nat_src_port",
                    "nat_dst_port",
                    "NAT Source IP",
                    "NAT Destination IP",
                    "NAT Source Port",
                    "NAT Destination Port",
                    "tran_src_ip",
                    "tran_src_port",
                    "tran_dst_ip",
                    "tran_dst_port",
                ]);
            }
        }
        keys
    }
    pub fn bounds(&self) -> (i64, i64) {
        let mut lo = if self.from == 0 { i64::MIN } else { self.from };
        let mut hi = if self.to == 0 {
            if self.from == 0 { UNDATED } else { UNDATED - 1 }
        } else {
            self.to - i64::from(self.exclusive)
        };
        if let (Some(c), Some(flow)) = (&self.correlation, &self.anchor) {
            lo = lo.max(flow.sec - c.seconds);
            hi = hi.min(flow.sec + c.seconds);
        }
        (lo, hi)
    }
    pub fn matches(&self, row: &Value, t: Time) -> bool {
        let fields = &row["Fields"];
        if self.marked && row["Mark"].is_null()
            || !self.category.is_empty() && row["Mark"]["Category"] != self.category
        {
            return false;
        }
        if !self.text.is_empty() {
            let raw = text(row, "Raw");
            if !raw.contains(&self.text)
                && (!self.fold_text || !raw.to_lowercase().contains(&self.text))
            {
                return false;
            }
        }
        if self
            .equals
            .iter()
            .any(|(k, v)| field(fields, k) != Some(v.as_str()))
            || self
                .conditions
                .iter()
                .any(|c| !field(fields, &c.field).is_some_and(|v| c.matches(v)))
        {
            return false;
        }
        if !self.blocked.is_empty() {
            let vendor = text(fields, "vendor");
            let action = text(fields, "action");
            if self.blocked != "all" && vendor != self.blocked
                || !ACTIONS[vendor].as_array().is_some_and(|actions| {
                    actions
                        .iter()
                        .any(|v| v.as_str().is_some_and(|a| a.eq_ignore_ascii_case(action)))
                })
            {
                return false;
            }
        }
        if !self.session.is_empty() && self.session != phase(fields) {
            return false;
        }
        if let (Some(c), Some(anchor)) = (&self.correlation, &self.anchor) {
            return Flow::read(fields, t, c.nat)
                .is_some_and(|flow| anchor.related(&flow, c.session));
        }
        true
    }
}

pub(super) fn phase(fields: &Value) -> &'static str {
    let kind = first(fields, &["type", "Type"]);
    match text(fields, "vendor") {
        "Palo Alto" if kind.eq_ignore_ascii_case("traffic") => match first(
            fields,
            &[
                "subtype",
                "Subtype",
                "Threat/Content Type",
                "threat_content_type",
            ],
        )
        .to_ascii_lowercase()
        .as_str()
        {
            "start" => "start",
            "end" => "end",
            _ => "unknown",
        },
        "Sophos" => match first(fields, &["connevent", "conn_event", "ConnEvent"])
            .to_ascii_lowercase()
            .as_str()
        {
            "start" => "start",
            "interim" => "interim",
            "stop" => "end",
            _ => "unknown",
        },
        "Cisco" => match text(fields, "message_id") {
            "302013" | "302015" => "start",
            "302014" | "302016" => "end",
            _ => "unknown",
        },
        "Juniper" => match text(fields, "action").to_ascii_uppercase().as_str() {
            "CREATE" => "start",
            "CLOSE" => "end",
            _ => "unknown",
        },
        "Fortinet" => {
            let subtype = first(fields, &["subtype", "Subtype", "FTNTFGTsubtype"]);
            if !kind.eq_ignore_ascii_case("traffic")
                && (!kind.is_empty()
                    || !subtype.eq_ignore_ascii_case("forward")
                        && !subtype.eq_ignore_ascii_case("local"))
            {
                return "unknown";
            }
            let action = text(fields, "action").to_ascii_lowercase();
            match action.as_str() {
                "deny" | "dns" | "ip-conn" => return "unknown",
                "start" => return "start",
                _ => (),
            }
            let log = first(fields, &["logid", "LogID", "Log ID", "FTNTFGTlogid"])
                .parse::<u64>()
                .unwrap_or_default();
            match log % 1_000_000 {
                15 => "start",
                20 => "interim",
                13 | 14 => "end",
                _ if matches!(
                    action.as_str(),
                    "close" | "timeout" | "client-rst" | "server-rst"
                ) =>
                {
                    "end"
                }
                _ => "unknown",
            }
        }
        _ => "unknown",
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Correlation {
    pub origin: i64,
    line: i64,
    source: String,
    member: String,
    seconds: i64,
    #[serde(rename = "NAT")]
    nat: bool,
    session: bool,
}

pub(super) use super::input::session_id;

type Endpoint = [Option<SocketAddr>; 2];

struct Flow {
    sec: i64,
    source: Endpoint,
    destination: Endpoint,
    protocol: String,
    session: String,
}

fn address(ip: &str, port: &str, default: Option<SocketAddr>) -> Option<SocketAddr> {
    let ip = match ip {
        "" | "0.0.0.0" | "::" | "-" => default?.ip(),
        _ => ip.parse::<IpAddr>().ok()?.to_canonical(),
    };
    let port = match port {
        "" | "0" | "-" => default?.port(),
        _ => port.parse::<u16>().ok()?,
    };
    (!ip.is_unspecified() && port > 0).then_some(SocketAddr::new(ip, port))
}
impl Flow {
    fn read(f: &Value, t: Time, nat: bool) -> Option<Self> {
        if t.0 == UNDATED {
            return None;
        }
        let src = address(text(f, "src_ip"), text(f, "src_port"), None)?;
        let dst = address(text(f, "dst_ip"), text(f, "dst_port"), None)?;
        let mut source = [Some(src), None];
        let mut destination = [Some(dst), None];
        if nat {
            source[1] = address(
                first(
                    f,
                    &[
                        "nat_src_ip",
                        "natsrc",
                        "transip",
                        "tran_src_ip",
                        "NAT Source IP",
                    ],
                ),
                first(
                    f,
                    &[
                        "nat_src_port",
                        "natsport",
                        "transport",
                        "tran_src_port",
                        "NAT Source Port",
                    ],
                ),
                Some(src),
            );
            destination[1] = address(
                first(
                    f,
                    &[
                        "nat_dst_ip",
                        "natdst",
                        "tranip",
                        "tran_dst_ip",
                        "NAT Destination IP",
                    ],
                ),
                first(
                    f,
                    &[
                        "nat_dst_port",
                        "natdport",
                        "tranport",
                        "tran_dst_port",
                        "NAT Destination Port",
                    ],
                ),
                Some(dst),
            );
        }
        let protocol = match text(f, "protocol") {
            "6" => "tcp".into(),
            "17" => "udp".into(),
            other => other.to_lowercase(),
        };
        Some(Self {
            sec: t.0,
            source,
            destination,
            protocol,
            session: session_id(f).to_owned(),
        })
    }
    fn related(&self, other: &Self, require_session: bool) -> bool {
        let common = |a: Endpoint, b: Endpoint| a.iter().any(|x| x.is_some() && b.contains(x));
        (!require_session || self.session == other.session)
            && (self.protocol.is_empty()
                || other.protocol.is_empty()
                || self.protocol == other.protocol)
            && (common(self.source, other.source) && common(self.destination, other.destination)
                || common(self.source, other.destination) && common(self.destination, other.source))
    }
}
