package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Keep duplicate fields separately instead of discarding earlier observations.
func add(f map[string]string, k, v string) error {
	if len(f) >= maxFields || len(k) > 4096 {
		return errors.New("más de 4096 campos o nombre de campo demasiado largo")
	}
	if _, ok := f[k]; ok {
		base := k
		k = base + ".2"
		_, ok = f[k]
		for i := len(f) + 1; ok; i++ {
			k = fmt.Sprintf("%s.%d", base, i)
			_, ok = f[k]
		}
	}
	f[k] = v
	return nil
}

func first(f map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := f[k]; v != "" && v != "-" && v != "null" {
			return v
		}
	}
	return ""
}
func set(f map[string]string, k, v string) {
	if _, ok := f[k]; !ok && v != "" && v != "-" {
		f[k] = v
	}
}

var stripKey = strings.NewReplacer("_", "", "-", "", ".", "", " ", "", "/", "", "@", "")

func fold(s string) string { return stripKey.Replace(strings.ToLower(s)) }

func brand(f map[string]string) string {
	hint := strings.ToLower(first(f, "devicevendor", "vendor", "observervendor", "manufacturer", "devicemodel", "product", "deviceproduct", "observerproduct", "device"))
	switch {
	case strings.Contains(hint, "forti") || f["devid"] != "" || f["ftntfgtlogid"] != "" || (f["logid"] != "" && f["vd"] != "") || f["policyid"] != "" && f["srcip"] != "":
		return "Fortinet"
	case strings.Contains(hint, "palo") || strings.Contains(hint, "pan-os") || f["receivetime"] != "" && (f["serialnumber"] != "" || f["serial"] != "" || f["sourcezone"] != "" || f["generatedtime"] != ""):
		return "Palo Alto"
	case strings.Contains(hint, "check point") || strings.Contains(hint, "checkpoint") || f["loguid"] != "" || f["originsicname"] != "" || (f["ifdir"] != "" && (f["orig"] != "" || f["origin"] != "")) || f["blade"] != "" && f["origin"] != "":
		return "Check Point"
	case strings.Contains(hint, "watchguard") || strings.Contains(hint, "firebox") || f["procid"] != "" && f["msgid"] != "" || f["disposition"] != "" && f["sourceinterface"] != "" && f["destinationinterface"] != "":
		return "WatchGuard"
	case strings.Contains(hint, "sonic") || f["fwaction"] != "" || f["sn"] != "" && (f["id"] == "firewall" || f["fw"] != "" && f["m"] != ""):
		return "SonicWall"
	case strings.Contains(hint, "sophos") || hint == "sfw" || f["logcomponent"] != "" && f["logsubtype"] != "":
		return "Sophos"
	case strings.Contains(hint, "juniper"):
		return "Juniper"
	case strings.Contains(hint, "cisco"):
		return "Cisco"
	case strings.Contains(hint, "pfsense"):
		return "pfSense"
	}
	return "Generic"
}

var timezone = regexp.MustCompile("^([+-][0-9]{2}):?([0-9]{2})$")
var localClock = regexp.MustCompile(`^[0-9]{4}[-/][0-9]{2}[-/][0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?$`)
var sysTime = regexp.MustCompile("^(?:<[0-9]{1,3}>[0-9]? *)?([0-9]{4}[-/][0-9]{2}[-/][0-9]{2}[T ][0-9:.,]+(?:Z| ?[-+][0-9:]+| UTC)?|[A-Z][a-z]{2} +[0-9]{1,2} (?:[0-9]{4} )?[0-9:]+)")

func stamp(f map[string]string, raw string) string {
	stamp := first(f, "timestamp", "time_generated", "generatedtime", "timegenerated", "devtime", "datetime", "starttime", "start", "rt", "eventcreated")
	if stamp == "" {
		date, clock := first(f, "date"), first(f, "time")
		stamp = strings.TrimSpace(date + " " + clock)
		if date == "" || clock == "" {
			if fallback := first(f, "eventtime", "ftntfgteventtime", "receivetime", "syslogtime"); fallback != "" {
				stamp = fallback
			}
		}
	}
	if stamp == "" {
		if match := sysTime.FindStringSubmatch(raw); match != nil {
			stamp = match[1]
		}
	}
	if n, err := strconv.ParseInt(stamp, 10, 64); err == nil {
		switch len(stamp) {
		case 10:
			return time.Unix(n, 0).UTC().Format(time.RFC3339)
		case 13:
			return time.UnixMilli(n).UTC().Format(time.RFC3339Nano)
		case 16:
			return time.UnixMicro(n).UTC().Format(time.RFC3339Nano)
		case 19:
			return time.Unix(0, n).UTC().Format(time.RFC3339Nano)
		}
	}
	return TimestampWithZone(stamp, first(f, "tz", "timezone"))
}

// TimezoneField identifies stored source fields that can provide a missing zone.
func TimezoneField(name string) string {
	switch k := fold(name); k {
	case "tz", "timezone":
		return k
	default:
		return ""
	}
}

// TimestampWithZone applies a device offset to a timestamp with no explicit zone.
func TimestampWithZone(stamp, zone string) string {
	if zone != "" && localClock.MatchString(stamp) {
		if zone == "UTC" || zone == "Z" {
			return zonedClock(stamp, "Z")
		}
		if m := timezone.FindStringSubmatch(zone); m != nil {
			return zonedClock(stamp, m[1]+":"+m[2])
		}
	}
	return stamp
}

func zonedClock(stamp, zone string) string {
	date := strings.ReplaceAll(stamp[:10], "/", "-")
	return date + "T" + stamp[11:] + zone
}

func normalize(e *Event) {
	f := e.Fields
	// Native FortiOS and positional PAN-OS keys already have a fixed spelling.
	idx := f
	if !(e.Vendor == "Fortinet" && f["logid"] != "" || e.Vendor == "Palo Alto" && f["time_generated"] != "") {
		idx = make(map[string]string, len(f))
		for k, v := range f {
			name := fold(k)
			if prev, ok := idx[name]; !ok || v < prev {
				idx[name] = v
			}
		}
	}
	if e.Vendor == "" {
		e.Vendor = brand(idx)
	}
	for _, side := range []string{"src", "dst"} {
		full := "source"
		if side == "dst" {
			full = "destination"
		}
		addr := first(idx, side+"ip", full+"ip", full+"address", side+"addr", side+"address", side, full, "cef"+side)
		port := first(idx, side+"port", full+"port", side[:1]+"pt", side[:1]+"port", full+"portnumber")
		if e.Vendor == "SonicWall" && strings.Contains(addr, ":") {
			if host, rest, ok := strings.Cut(addr, ":"); ok && strings.Contains(host, ".") && !strings.Contains(host, "[") {
				addr = host
				port, rest, _ = strings.Cut(rest, ":")
				var name string
				rest, name, _ = strings.Cut(rest, ":")
				set(f, side+"_hostname", name)
				set(f, side+"_interface", rest)
			} else if strings.HasPrefix(addr, "[") {
				if host, tail, ok := strings.Cut(addr, "]:"); ok {
					addr = host[1:]
					port, rest, _ = strings.Cut(tail, ":")
					set(f, side+"_interface", rest)
				}
			} else if i := strings.LastIndexByte(addr, ':'); i > 0 {
				if j := strings.LastIndexByte(addr[:i], ':'); j > 0 {
					if _, err := netip.ParseAddr(addr[:j]); err == nil && strings.HasPrefix(addr[i+1:], "X") {
						set(f, side+"_interface", addr[i+1:])
						addr, port = addr[:j], addr[j+1:i]
					}
				}
			}
		}
		if _, err := netip.ParseAddr(addr); err == nil {
			set(f, side+"_ip", addr)
		}
		if side == "dst" && port == "" && e.Vendor == "Check Point" {
			port = idx["service"]
		}
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			set(f, side+"_port", port)
		}
	}
	set(f, "action", first(idx, "action", "act", "fwaction", "eventaction", "logsubtype", "disposition", "verdict", "deviceaction", "status"))
	set(f, "rule", first(idx, "rule", "rulename", "accessrulename", "policyname", "policyid", "ftntfgtpolicyid", "fwrulename", "fwruleid", "ruleid", "matchid", "acl", "policy", "auth_policy"))
	proto, _, _ := strings.Cut(first(idx, "protocol", "proto", "ipprotocol", "networktransport", "protocolid"), "/")
	if proto == "" && e.Vendor == "WatchGuard" {
		_, proto, _ = strings.Cut(idx["service"], "/")
	}
	switch proto {
	case "1":
		proto = "icmp"
	case "6":
		proto = "tcp"
	case "17":
		proto = "udp"
	case "58":
		proto = "icmpv6"
	}
	set(f, "protocol", proto)
	// Preserve the native columns. A hostname or destination IP is not a DNS query.
	set(f, "query", first(idx, "query", "qname", "dnsquestionname", "dnsquery", "dns_query", "dnsqueryname", "dnsrrname"))
	set(f, "method", first(idx, "method", "httpmethod", "httprequestmethod", "csmethod", "requestmethod"))
	set(f, "url", first(idx, "url", "urlfull", "urloriginal", "requesturl", "curi", "csuri", "urlfilename", "url_filename"))
	agent := first(idx, "useragent", "useragentoriginal", "httpuseragent", "cuseragent", "csuseragent", "cs(useragent)", "requestclientapplication")
	if agent == "" && e.Vendor == "Fortinet" {
		agent = idx["agent"]
	}
	set(f, "user_agent", agent)
	set(f, "bytes", first(idx, "bytes", "totalbytes", "networkbytes", "size", "length"))
	if e.Vendor == "Netfilter" || e.Vendor == "Proxmox" {
		// In UDP logs the second LEN describes the payload, the first is the IP packet.
		set(f, "bytes", f["LEN"])
	}
	if f["bytes"] == "" {
		tx, a := strconv.ParseUint(first(idx, "sentbyte", "sentbytes", "bytessent", "sent", "out", "bytesfromclient"), 10, 64)
		rx, b := strconv.ParseUint(first(idx, "rcvdbyte", "rcvdbytes", "bytesreceived", "receivedbytes", "rcvd", "in", "bytesfromserver"), 10, 64)
		if a == nil && b == nil && tx+rx >= tx {
			f["bytes"] = strconv.FormatUint(tx+rx, 10)
		}
	}
	if t := stamp(idx, e.Raw); t != "" {
		if original, ok := f["timestamp"]; ok && original != t {
			set(f, "timestamp_original", original)
		}
		f["timestamp"] = t
	}
}
