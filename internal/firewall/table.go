package firewall

import (
	"encoding/csv"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

type delimited struct {
	sep   rune
	names []string
}

func split(raw string, sep rune) ([]string, error) {
	if sep == ' ' {
		return strings.Fields(raw), nil
	}
	if strings.Count(raw, string(sep)) > maxFields*2 {
		return nil, errors.New("registro CSV con demasiados separadores")
	}
	if !strings.ContainsRune(raw, '"') {
		return strings.Split(raw, string(sep)), nil
	}
	r := csv.NewReader(strings.NewReader(raw))
	r.Comma = sep
	return r.Read()
}

func header(raw string) delimited {
	if strings.HasPrefix(strings.TrimSpace(raw), "{") || strings.HasPrefix(raw, "<") {
		return delimited{}
	}
	for _, sep := range []rune{'\t', ';', ',', '|'} {
		if !strings.ContainsRune(raw, sep) {
			continue
		}
		names, err := split(raw, sep)
		if err != nil || len(names) < 2 {
			continue
		}
		known, labels := 0, 0
		for i, name := range names {
			name = strings.TrimSpace(name)
			names[i] = name
			switch fold(name) {
			case "timestamp", "time", "date", "datetime", "receivetime", "generatedtime", "src", "source", "srcip", "sourceip", "sourceaddress", "dst", "destination", "dstip", "destinationip", "destinationaddress", "action", "protocol", "eventtime", "srcport", "dstport", "logid", "transip", "spt", "dpt", "origin", "blade", "message", "serialnumber", "rulename", "devname", "devicename", "vendor":
				known++
			}
			if name != "" && len(name) < 160 && !strings.ContainsAny(name, "=:") && strings.IndexFunc(name, unicode.IsLetter) != -1 {
				labels++
			}
		}
		if known >= 2 || labels == len(names) && !strings.Contains(raw, "=") && !strings.Contains(raw, "CEF:") && !strings.Contains(raw, "LEEF:") {
			return delimited{sep, names}
		}
	}
	return delimited{}
}
func (d delimited) read(e *Event) error {
	vals, err := split(e.Raw, d.sep)
	if err != nil {
		return err
	}
	if d.sep == ' ' {
		e.Vendor = "Windows Firewall"
	}
	return columns(e.Fields, d.names, vals)
}
func columns(f map[string]string, names, vals []string) error {
	for i, v := range vals {
		name := ""
		if i < len(names) {
			name = names[i]
		}
		if name == "" || name == "_" {
			name = fmt.Sprintf("field_%d", i+1)
		}
		if err := add(f, name, v); err != nil {
			return err
		}
	}
	return nil
}

// PAN-OS shares a prefix across log types. Leave version-specific trailing positions numbered.
const panBase = "future_use receive_time serial type subtype _ time_generated "
const panNet = "src dst natsrc natdst rule srcuser dstuser app vsys from to inbound_if outbound_if log_action _ sessionid repeatcnt sport dport natsport natdport flags proto action "

var panColumns = map[string][]string{
	"TRAFFIC":        strings.Fields(panBase + panNet + "bytes bytes_sent bytes_received packets start elapsed category _ seqno actionflags srcloc dstloc _ pkts_sent pkts_received session_end_reason dg_hier_level_1 dg_hier_level_2 dg_hier_level_3 dg_hier_level_4 vsys_name device_name action_source"),
	"THREAT":         strings.Fields(panBase + panNet + "url_filename threatid category severity direction seqno actionflags srcloc dstloc _ contenttype pcap_id filedigest cloud url_idx user_agent filetype xff referer sender subject recipient reportid"),
	"SYSTEM":         strings.Fields(panBase + "vsys eventid object _ _ module severity description seqno actionflags"),
	"CONFIG":         strings.Fields(panBase + "host vsys command admin client result path before_change after_change seqno actionflags"),
	"AUTHENTICATION": strings.Fields(panBase + "vsys src user normalized_user object auth_policy repeatcnt auth_id vendor log_action server_profile description client_type event_type factor_number seqno actionflags"),
	"USERID":         strings.Fields(panBase + "vsys src user data_source_name eventid repeatcnt timeout sport dport datasource data_source_type seqno actionflags"),
	"HIPMATCH":       strings.Fields(panBase + "srcuser vsys machine_name os src hip repeatcnt hip_type _ _ seqno actionflags"),
	"GLOBALPROTECT":  strings.Fields(panBase + "vsys eventid stage auth_method tunnel_type srcuser src_region machine_name public_ip public_ipv6 private_ip private_ipv6 hostid client_serial client_ver client_os client_os_ver repeatcnt reason error description status location login_duration connect_method error_code portal seqno actionflags"),
	"DECRYPTION":     strings.Fields(panBase + panNet + "tunnel _ _ src_vm_uuid dst_vm_uuid rule_uuid"),
}

func positional(e *Event) (bool, error) {
	raw := e.Raw
	sep := ','
	if !strings.Contains(raw, ",") {
		sep = 0
		for _, s := range []rune{'\t', ';', '|'} {
			if strings.ContainsRune(raw, s) && !strings.Contains(raw, "=") {
				sep = s
				break
			}
		}
	}
	if sep == 0 {
		return false, nil
	}
	if i := strings.Index(raw, "filterlog:"); i >= 0 {
		raw = strings.TrimSpace(raw[i+len("filterlog:"):])
	}
	cols, err := split(raw, sep)
	if errors.Is(err, csv.ErrBareQuote) && strings.Contains(raw, ",THREAT,") {
		// Some PAN threat exports append a non-CSV metadata field after the stable prefix.
		reader := csv.NewReader(strings.NewReader(raw))
		reader.LazyQuotes = true
		cols, err = reader.Read()
		e.Fields["parse_warning"] = "nonstandard_csv_quotes"
	}
	if err != nil {
		return false, nil
	}
	if len(cols) < 7 || sep != ',' {
		return unnamed(e, cols)
	}
	kind := cols[3]
	if kind == "URL" || kind == "URLFILTERING" {
		kind = "THREAT"
	}
	if kind == "AUTH" {
		kind = "AUTHENTICATION"
	}
	if names, ok := panColumns[kind]; ok {
		e.Vendor = "Palo Alto"
		if i := strings.LastIndexByte(cols[0], ' '); i >= 0 {
			e.Fields["syslog_header"] = cols[0][:i]
			cols[0] = cols[0][i+1:]
		}
		return true, columns(e.Fields, names, cols)
	}
	if len(cols) >= 17 && (cols[6] == "pass" || cols[6] == "block" || cols[6] == "match") && (cols[8] == "4" || cols[8] == "6") {
		e.Vendor = "pfSense"
		if strings.Contains(cols[0], " filterlog ") {
			i := strings.LastIndexByte(cols[0], ' ')
			e.Fields["syslog_header"], cols[0] = cols[0][:i], cols[0][i+1:]
		}
		names := "rule subrule anchor tracker interface reason action direction ip_version "
		if cols[8] == "4" {
			names += "tos ecn ttl id offset flags protocol_id protocol "
		} else {
			names += "traffic_class flow_label hop_limit protocol protocol_id "
		}
		names += "length src dst "
		proto := cols[16]
		if cols[8] == "6" {
			proto = cols[12]
		}
		if strings.EqualFold(proto, "tcp") || strings.EqualFold(proto, "udp") {
			names += "src_port dst_port data_length tcp_flags sequence ack window urg options"
		}
		return true, columns(e.Fields, strings.Fields(names), cols)
	}
	return unnamed(e, cols)
}

func unnamed(e *Event, cols []string) (bool, error) {
	if len(cols) < 3 || strings.Contains(e.Raw, "=") {
		return false, nil
	}
	return true, columns(e.Fields, nil, cols)
}
