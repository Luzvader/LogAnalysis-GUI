package firewall

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	proxmox     = regexp.MustCompile(`^(\d+) (\d+) (\S+) (\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}) (?:(?:policy )?([\w-]+): )?(?:IN|OUT)=`)
	watchSys    = regexp.MustCompile("(?i)\\b(Allow|Deny|Drop|Reject) +(\\S+) +(\\S+(?: +-\\S+)?) +(?:(\\d+) +)?(tcp|udp|icmp6?|esp|gre|ah) +(?:\\d+ +\\d+ +)?([.0-9a-f:]+) +([.0-9a-f:]+)(?: +(\\d+) +(\\d+))?")
	watchClock  = regexp.MustCompile("\\(([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.Z+-]+)\\)")
	asaID       = regexp.MustCompile("%(?:ASA|FTD)-(?:[a-zA-Z]+-)?([0-9])-([0-9]+):")
	asaNAT      = regexp.MustCompile("(?i)(Built|Teardown) (?:dynamic|static) (\\w+) translation from ([^: ]+):([.0-9a-f:]+)/([0-9]+) to ([^: ]+):([.0-9a-f:]+)/([0-9]+)")
	watch       = regexp.MustCompile("(?i)\\b(Allow|Deny|Drop|Reject) +([.0-9a-f:]+) +([.0-9a-f:]+) +(\\S+) +(?:(\\d+) +(\\d+) +)?(\\S+) +(\\S+) +.*?\\(([^()]*)\\)")
	asa         = regexp.MustCompile("(?i)%(?:ASA|FTD)-([0-9])-([0-9]+): (Deny|Built|Teardown) *(inbound |outbound )?(\\w+).*?(?:src|for) +([^: ]+):([.0-9a-f:]+)/([0-9]+).*?(?:dst|to) +([^: ]+):([.0-9a-f:]+)/([0-9]+)")
	asaRule     = regexp.MustCompile("access-group +\"([^\"]+)\"")
	flow        = regexp.MustCompile("([.0-9a-fA-F:]+)/([0-9]+)->([.0-9a-fA-F:]+)/([0-9]+)")
	cefUnescape = strings.NewReplacer("\\=", "=", "\\|", "|", "\\\\", "\\", "\\n", "\n", "\\r", "\r")
	unescape    = strings.NewReplacer("\\\"", "\"", "\\\\", "\\")
)

func message(e *Event) error {
	raw, f := e.Raw, e.Fields
	switch {
	case strings.Contains(raw, "CEF:"):
		return extension(e, raw[strings.Index(raw, "CEF:"):], true)
	case strings.Contains(raw, "LEEF:"):
		return extension(e, raw[strings.Index(raw, "LEEF:"):], false)
	case strings.Contains(raw, "logid=") && (strings.Contains(raw, "devid=") || strings.Contains(raw, "vd=") || strings.Contains(raw, "srcip=")):
		e.Vendor = "Fortinet"
	case strings.Contains(raw, "CheckPoint ") || strings.Contains(raw, " CP-GW ") || strings.Contains(raw, "[action:\"") || strings.Contains(raw, "loguid:\""):
		e.Vendor = "Check Point"
		if _, data, ok := strings.Cut(raw, "["); ok {
			raw = data
		}
	case strings.Contains(raw, "msg_id=") || strings.Contains(raw, "proc_id="):
		e.Vendor = "WatchGuard"
		if m := watch.FindStringSubmatch(raw); m != nil {
			if err := columns(f, strings.Fields("action src_ip dst_ip service src_port dst_port src_interface dst_interface rule"), m[1:]); err != nil {
				return err
			}
			f["protocol"] = m[4][strings.LastIndexByte(m[4], '/')+1:]
		} else if m := watchSys.FindStringSubmatch(raw); m != nil {
			if err := columns(f, strings.Fields("action src_interface dst_interface length protocol src_ip dst_ip src_port dst_port"), m[1:]); err != nil {
				return err
			}
			if i := strings.LastIndexByte(raw, '('); i >= 0 && strings.HasSuffix(raw, ")") {
				f["rule"] = raw[i+1 : len(raw)-1]
			}
			if clock := watchClock.FindStringSubmatch(raw); clock != nil {
				f["syslog_time"] = clock[1]
			}
		}
	case strings.Contains(raw, "%ASA-") || strings.Contains(raw, "%FTD-"):
		e.Vendor = "Cisco"
		if m := asa.FindStringSubmatch(raw); m != nil {
			if m[4] == "outbound " {
				for i := 6; i < 9; i++ {
					m[i], m[i+3] = m[i+3], m[i]
				}
			}
			if err := columns(f, strings.Fields("severity message_id action direction protocol src_interface src_ip src_port dst_interface dst_ip dst_port"), m[1:]); err != nil {
				return err
			}
			if rule := asaRule.FindStringSubmatch(raw); rule != nil {
				f["rule"] = rule[1]
			}
		} else if id := asaID.FindStringSubmatch(raw); id != nil {
			f["severity"], f["message_id"] = id[1], id[2]
			if m := asaNAT.FindStringSubmatch(raw); m != nil {
				if err := columns(f, strings.Fields("action protocol real_interface real_ip real_port mapped_interface mapped_ip mapped_port"), m[1:]); err != nil {
					return err
				}
			}
		}
	case strings.Contains(raw, "RT_FLOW_SESSION_") || strings.Contains(raw, "APPTRACK_SESSION_"):
		e.Vendor = "Juniper"
		action := strings.SplitN(raw[strings.Index(raw, "_SESSION_")+len("_SESSION_"):], " ", 2)[0]
		f["action"] = strings.TrimSuffix(action, ":")
		if m := flow.FindStringSubmatch(raw); m != nil {
			return columns(f, strings.Fields("src_ip src_port dst_ip dst_port"), m[1:])
		}
	case strings.Contains(raw, " SRC=") && strings.Contains(raw, " DST=") && strings.Contains(raw, " PROTO="):
		if m := proxmox.FindStringSubmatch(raw); m != nil {
			e.Vendor = "Proxmox"
			f["vmid"], f["log_level"], f["chain"] = m[1], m[2], m[3]
			if ts, err := time.Parse("2/Jan/2006:15:04:05 -0700", m[4]); err == nil {
				f["timestamp"] = ts.Format(time.RFC3339)
			}
			set(f, "action", m[5])
		} else if strings.Contains(raw, " kernel: ") && (strings.Contains(raw, " IN=") || strings.Contains(raw, " OUT=")) {
			e.Vendor = "Netfilter"
		}
	default:
		if ok, err := positional(e); ok || err != nil {
			return err
		}
	}
	return keyValues(f, raw, e.Vendor == "Check Point", false)
}

func extension(e *Event, s string, cef bool) error {
	names := []string{"format", "deviceVendor", "deviceProduct", "deviceVersion", "eventID"}
	if cef {
		names = append(names, "name", "severity")
	} else if strings.HasPrefix(s, "LEEF:2.") {
		names = append(names, "delimiter")
	}
	for _, key := range names {
		i := 0
		for i < len(s) && s[i] != '|' {
			if s[i] == '\\' {
				i++
			}
			i++
		}
		if i >= len(s) {
			return errors.New("cabecera CEF/LEEF incompleta")
		}
		e.Fields[key] = cefUnescape.Replace(s[:i])
		s = s[i+1:]
	}
	if cef {
		return keyValues(e.Fields, s, false, true)
	}
	delim := e.Fields["delimiter"]
	if delim == "" {
		delim = "\t"
	}
	if strings.HasPrefix(delim, "0x") || strings.HasPrefix(delim, "x") {
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(delim, "0"), "x"), 16, 16)
		if err != nil {
			return err
		}
		delim = string(rune(n))
	}
	for attr := range strings.SplitSeq(s, delim) {
		if k, v, ok := strings.Cut(attr, "="); ok {
			if err := add(e.Fields, strings.TrimSpace(k), v); err != nil {
				return err
			}
		}
	}
	return nil
}

func keyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-' || c == '/'
}
func keyValues(f map[string]string, raw string, cp, cef bool) error {
	for i := 0; i < len(raw); {
		start := i
		for i < len(raw) && keyByte(raw[i]) {
			i++
		}
		colon := cp && i < len(raw) && raw[i] == ':'
		if i == len(raw) || start == i || raw[i] != '=' && !colon {
			i++
			continue
		}
		k := raw[start:i]
		i++
		if colon {
			for i < len(raw) && raw[i] == ' ' {
				i++
			}
		}
		var v string
		if !cef && i < len(raw) && raw[i] == '"' {
			i++
			start = i
			for i < len(raw) && raw[i] != '"' {
				if raw[i] == '\\' && i+1 < len(raw) {
					i++
				}
				i++
			}
			v = raw[start:i]
			if strings.ContainsRune(v, '\\') {
				v = unescape.Replace(v)
			}
			i++
		} else {
			start = i
			for i < len(raw) {
				c := raw[i]
				if c == '\t' || c == '\r' || c == '\n' || colon && c == ';' {
					break
				}
				if c == ' ' || !cef && (c == ',' || c == ';' || c == '|') {
					if !cef && !colon {
						break
					}
					j := i + 1
					for j < len(raw) && keyByte(raw[j]) {
						j++
					}
					if j > i+1 && j < len(raw) && raw[j] == '=' {
						break
					}
				}
				i++
			}
			v = raw[start:i]
			if cef {
				v = cefUnescape.Replace(strings.TrimRight(v, " "))
			}
		}
		if err := add(f, k, v); err != nil {
			return err
		}
	}
	return nil
}
