package firewall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf16"
)

const forti = "<189>date=2026-01-02 time=03:04:05 tz=\"+0100\" devname=\"test-fw\" devid=\"FGT-LAB\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"root\" srcip=192.0.2.1 srcport=50000 srcintf=\"lan\" dstip=198.51.100.1 dstport=443 dstintf=\"wan\" sessionid=99 proto=6 action=\"accept\" policyid=4 policyname=\"Lab users\" service=\"HTTPS\" duration=20 sentbyte=101 rcvdbyte=303 sentpkt=3 rcvdpkt=2 msg=\"quote \\\"ok\\\"\""

const pan = "1,2026/01/02 03:04:06,001234,"
const network = ",end,0,2026/01/02 03:04:05,192.0.2.3,198.51.100.2,,,\"Office, web\",,,ssl,vsys1,trust,out,e1,e2,profile,,1,1,3456,443,,,0,tcp,allow,"

func parseEvents(t *testing.T, data string) []Event {
	t.Helper()
	var result []Event
	if err := Parse(iotest.OneByteReader(strings.NewReader(data)), func(e Event) error { result = append(result, e); return nil }); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestNetworkDetectionFields(t *testing.T) {
	for _, tc := range []struct {
		raw    string
		fields map[string]string
	}{
		{`devid=FGT logid=01 qname=lab.example. httpmethod=PUT agent="Example 1.0"`, map[string]string{"query": "lab.example.", "method": "PUT", "user_agent": "Example 1.0", "agent": "Example 1.0"}},
		{`{"dns":{"question":{"name":"lab.example"}},"http":{"request":{"method":"GET"}},"user_agent":{"original":"Example"},"url":{"full":"https://lab.example/"}}`, map[string]string{"query": "lab.example", "method": "GET", "user_agent": "Example", "url": "https://lab.example/"}},
		{"src_ip,c-useragent,cs-method,c-uri\n192.0.2.1,Example,POST,https://lab.example/", map[string]string{"method": "POST", "user_agent": "Example", "url": "https://lab.example/"}},
		{pan + "THREAT" + network + "lab.example/path,40000,web,medium", map[string]string{"url": "lab.example/path", "url_filename": "lab.example/path"}},
		{`query=original dns_query=second user_agent=first agent=unrelated`, map[string]string{"query": "original", "user_agent": "first", "dns_query": "second"}},
		{`dstip=192.0.2.10 hostname=lab.example agent=collector`, map[string]string{"query": "", "user_agent": "", "url": ""}},
	} {
		events := parseEvents(t, tc.raw)
		if len(events) != 1 {
			t.Fatalf("%s: %d events", tc.raw, len(events))
		}
		for k, want := range tc.fields {
			got, exists := events[0].Fields[k]
			if got != want || exists != (want != "") {
				t.Errorf("%s: %s = %q, want %q (present %v)", tc.raw, k, got, want, exists)
			}
		}
	}
}

func TestFormats(t *testing.T) {
	for _, tc := range []struct {
		name, input, vendor string
		want                map[string]string
	}{
		{"forti", forti, "Fortinet", map[string]string{"timestamp": "2026-01-02T03:04:05+01:00", "src_ip": "192.0.2.1", "dst_ip": "198.51.100.1", "src_port": "50000", "dst_port": "443", "msg": "quote \"ok\"", "policyname": "Lab users", "protocol": "tcp", "proto": "6", "bytes": "404", "action": "accept", "rule": "Lab users"}},
		{"PAN traffic", "<14>Jan  2 03:04:05 lab " + pan + "TRAFFIC" + network + "88,56,32", "Palo Alto", map[string]string{"timestamp": "2026/01/02 03:04:05", "src_ip": "192.0.2.3", "dst_port": "443", "bytes": "88", "action": "allow", "rule": "Office, web"}},
		{"PAN threat", pan + "THREAT" + network + "page,40000,web,medium", "Palo Alto", map[string]string{"threatid": "40000", "severity": "medium", "src_port": "3456"}},
		{"PAN system", pan + "SYSTEM,general,,2026/01/02 03:04:05,vsys1,id,object,,,device,info,hello", "Palo Alto", map[string]string{"severity": "info", "description": "hello"}},
		{"PAN config", pan + "CONFIG,config,,2026/01/02 03:04:05,host,vsys1,edit,alex,api,succeeded", "Palo Alto", map[string]string{"command": "edit", "admin": "alex"}},
		{"Check Point", "<134>1 2026-01-01T10:00:04Z lab CheckPoint 1 - [action:\"Drop\"; loguid:\"x\"; src:\"192.0.2.10\"; dst:\"203.0.113.1\"; s_port:\"4501\"; service:\"53\"; proto:\"17\"; rule_name:\"DNS lab\"; time:\"1704067200\";]", "Check Point", map[string]string{"timestamp": "2024-01-01T00:00:00Z", "action": "Drop", "src_ip": "192.0.2.10", "dst_port": "53", "protocol": "udp", "rule": "DNS lab", "src_port": "4501"}},
		{"WatchGuard", "2026-01-02 03:04:05 Member2 Allow 192.0.2.2 198.51.100.3 https/tcp 43000 443 Trusted External Allowed (Lab web-00) proc_id=\"firewall\" msg_id=\"3000-0000\" sent_bytes=\"10\" rcvd_bytes=\"12\"", "WatchGuard", map[string]string{"action": "Allow", "timestamp": "2026-01-02 03:04:05", "dst_port": "443", "rule": "Lab web-00", "protocol": "tcp", "bytes": "22"}},
		{"WatchGuard ICMP", "2026-01-02 03:04:05 Deny 192.0.2.2 198.51.100.3 echo-request/icmp Trusted Firebox Denied 84 64 (Ping-00) proc_id=\"firewall\" msg_id=\"3000-0000\"", "WatchGuard", map[string]string{"action": "Deny", "protocol": "icmp", "src_interface": "Trusted", "rule": "Ping-00"}},
		{"SonicWall", "Jan  2 03:04:05 host id=firewall sn=A1 time=\"2026-01-02 03:04:05\" src=192.0.2.2:53001:X0 dst=198.51.100.3:80:X1 proto=tcp/http sent=15 rcvd=2048 rule=\"4 (Lab)\" fw_action=\"drop\"", "SonicWall", map[string]string{"src": "192.0.2.2:53001:X0", "src_ip": "192.0.2.2", "dst_port": "80", "src_interface": "X0", "protocol": "tcp", "action": "drop", "bytes": "2063", "rule": "4 (Lab)"}},
		{"SonicWall IPv6", "id=firewall sn=A1 src=[2001:db8::1]:1000:X0 dst=[2001:db8::2]:22:X1 proto=tcp/ssh", "SonicWall", map[string]string{"src_ip": "2001:db8::1", "dst_port": "22"}},
		{"CEF", "Dec 14 01:02:03 lab CEF: 0|Fortinet|Fortigate|7|9|alert\\|web|5|src=192.0.2.1 dst=203.0.113.1 spt=48000 dpt=443 proto=6 act=block FTNTFGTpolicyid=3 msg=Lab user\\=bob out=40 in=60", "Fortinet", map[string]string{"src_ip": "192.0.2.1", "src_port": "48000", "action": "block", "rule": "3", "name": "alert|web", "msg": "Lab user=bob", "bytes": "100"}},
		{"LEEF 1", "LEEF:1.0|Check Point|Firewall|R8|Drop|src=192.0.2.2\tdst=198.51.100.1\tdstPort=8080", "Check Point", map[string]string{"src_ip": "192.0.2.2", "dst_port": "8080"}},
		{"LEEF 2", "LEEF:2.0|Palo Alto Networks|PAN-OS|11|10|x5E|src=192.0.2.2^dst=198.51.100.1^action=deny", "Palo Alto", map[string]string{"src_ip": "192.0.2.2", "action": "deny"}},
		{"Sophos", "device=\"SFW\" log_component=\"Firewall\" log_subtype=\"Denied\" src_ip=\"192.0.2.1\" dst_ip=\"198.51.100.2\" protocol=\"TCP\" fw_rule_id=\"11\"", "Sophos", map[string]string{"src_ip": "192.0.2.1", "action": "Denied", "rule": "11"}},
		{"ASA", "%ASA-4-106023: Deny tcp src outside:192.0.2.1/50000 dst inside:198.51.100.2/445 by access-group \"access_lab\"", "Cisco", map[string]string{"src_ip": "192.0.2.1", "dst_port": "445", "action": "Deny", "rule": "access_lab"}},
		{"ASA outbound", "%ASA-6-302013: Built outbound TCP connection 1 for outside:192.0.2.1/443 (192.0.2.1/443) to inside:198.51.100.2/55555 (198.51.100.2/55555)", "Cisco", map[string]string{"src_ip": "198.51.100.2", "dst_port": "443", "action": "Built"}},
		{"SRX", "<14>1 2026-01-02T03:04:05Z lab RT_FLOW - RT_FLOW_SESSION_CLOSE [junos@1 source-address=\"192.0.2.100\" destination-address=\"198.51.100.2\" destination-port=\"80\" policy-name=\"lab\"]", "Juniper", map[string]string{"src_ip": "192.0.2.100", "dst_port": "80", "rule": "lab", "action": "CLOSE"}},
		{"pfSense", "Jan  2 03:04:05 lab filterlog: 1,,,100,em0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,64,192.0.2.1,198.51.100.2,4444,80,0,S", "pfSense", map[string]string{"src_ip": "192.0.2.1", "dst_port": "80", "protocol": "tcp", "action": "block", "bytes": "64"}},
		{"W3C", "#Version: 1.5\r\n#Software: Microsoft Windows Firewall\r\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size\r\n2026-01-01 03:04:05 DROP TCP 192.0.2.1 198.51.100.2 1234 443 80", "Windows Firewall", map[string]string{"timestamp": "2026-01-01 03:04:05", "dst_port": "443", "bytes": "80"}},
		{"CSV PAN", "\ufeffReceive Time,Serial Number,Source Address,Destination Address,Source Port,Destination Port,Rule Name,IP Protocol,Action\n2026-01-01 01:02:03,0123,192.0.2.1,198.51.100.1,8888,443,Web,tcp,deny", "Palo Alto", map[string]string{"Source Address": "192.0.2.1", "src_ip": "192.0.2.1", "action": "deny", "protocol": "tcp", "rule": "Web"}},
		{"CSV CP", "num;date;time;orig;i/f_dir;product;src;dst;service;action\n1;2026-01-02;03:04:05;gw;inbound;VPN-1;192.0.2.1;198.51.100.2;80;Accept", "Check Point", map[string]string{"src_ip": "192.0.2.1", "dst_port": "80", "action": "Accept"}},
		{"TSV", "src\tdst\tcustom\tcustom\n192.0.2.5\t198.51.100.1\tabc\tdef", "Generic", map[string]string{"custom": "abc", "custom.2": "def", "src_ip": "192.0.2.5"}},
		{"JSON", "{\"observer\":{\"vendor\":\"Palo Alto Networks\"},\"source\":{\"ip\":\"192.0.2.1\"},\"id\":9876543210987654321,\"id\":2,\"meta\":[\"x\",\"y\"]}", "Palo Alto", map[string]string{"source.ip": "192.0.2.1", "src_ip": "192.0.2.1", "id": "9876543210987654321", "id.2": "2", "meta[1]": "y"}},
		{"raw", "unknown event text", "Generic", map[string]string{}},
		{"CSV sin cabecera", "2026-01-02,192.0.2.1,198.51.100.1,permit", "Generic", map[string]string{"field_2": "192.0.2.1", "field_4": "permit"}},
		{"TSV sin cabecera", "2026-01-02\t192.0.2.1\t198.51.100.1\tpermit", "Generic", map[string]string{"field_2": "192.0.2.1", "field_4": "permit"}},
		{"PAN auth", pan + "AUTH,auth,,2026/01/02 03:04:05,vsys1,192.0.2.1,alice,alice,obj,login", "Palo Alto", map[string]string{"src_ip": "192.0.2.1", "rule": "login"}},
		{"PAN userid", pan + "USERID,login,,2026/01/02 03:04:05,vsys1,192.0.2.1,alice,lab,login,1,100,43000,443", "Palo Alto", map[string]string{"src_ip": "192.0.2.1", "dst_port": "443", "user": "alice"}},
		{"PAN HIP", pan + "HIPMATCH,match,,2026/01/02 03:04:05,alice,vsys1,lab,win,192.0.2.1,labhip", "Palo Alto", map[string]string{"src_ip": "192.0.2.1", "hip": "labhip"}},
		{"PAN GP", pan + "GLOBALPROTECT,gp,,2026/01/02 03:04:05,vsys1,logout,auth,cert,ssl,alice,region,lab,192.0.2.1", "Palo Alto", map[string]string{"public_ip": "192.0.2.1", "eventid": "logout"}},
		{"PAN decryption", pan + "DECRYPTION" + network + "ssl", "Palo Alto", map[string]string{"tunnel": "ssl", "dst_port": "443"}},
		{"PAN URL", pan + "URL" + network + "example.test,10,web,medium", "Palo Alto", map[string]string{"url_filename": "example.test", "severity": "medium"}},
		{"PAN XML", "<entry logid=\"8\"><receive_time>2026/01/02 03:04:05</receive_time><serial>001</serial><src>192.0.2.1</src><dst>203.0.113.1</dst><dport>80</dport><rule>A &amp; B</rule></entry>", "Palo Alto", map[string]string{"src_ip": "192.0.2.1", "dst_port": "80", "rule": "A & B", "logid": "8"}},
		{"SonicWall IPv6 raw", "id=firewall sn=A1 src=2001:db8::1:1000:X0 dst=2001:db8::2:22:X1 proto=tcp/ssh", "SonicWall", map[string]string{"src_ip": "2001:db8::1", "dst_port": "22"}},
		{"pfSense v6", "1,,,10,em0,match,pass,in,6,0x0,0x0,64,udp,17,64,2001:db8::1,2001:db8::2,50101,53,8", "pfSense", map[string]string{"src_ip": "2001:db8::1", "dst_port": "53", "protocol": "udp"}},
		{"pfSense RFC5424", "<134>1 2026-03-14T05:34:12Z fw.example filterlog 12 - - 14,,,4,em0,match,block,in,6,0x0,0x0,60,TCP,6,64,2001:db8::1,2001:db8::2,51234,443,0,S", "pfSense", map[string]string{"timestamp": "2026-03-14T05:34:12Z", "rule": "14", "src_port": "51234", "dst_port": "443", "protocol": "TCP", "syslog_header": "<134>1 2026-03-14T05:34:12Z fw.example filterlog 12 - -"}},
		{"Netfilter", "Oct  7 04:32:10 host kernel: [500.23] IN=eth0 OUT= SRC=192.0.2.3 DST=192.0.2.5 LEN=60 PROTO=TCP SPT=2345 DPT=443", "Netfilter", map[string]string{"timestamp": "Oct  7 04:32:10", "src_ip": "192.0.2.3", "dst_port": "443", "bytes": "60", "action": ""}},
		{"Proxmox", "12 3 tap12i0-IN 13/May/2026:04:32:10 +0200 policy DROP: IN=eth0 OUT= SRC=192.0.2.3 DST=192.0.2.5 LEN=60 PROTO=UDP SPT=2345 DPT=53 LEN=40", "Proxmox", map[string]string{"timestamp": "2026-05-13T04:32:10+02:00", "vmid": "12", "chain": "tap12i0-IN", "action": "DROP", "src_ip": "192.0.2.3", "dst_port": "53", "bytes": "60", "LEN.2": "40"}},
		{"Proxmox missing verdict", "0 2 PVEFW-HOST-OUT 14/May/2026:04:32:10 -0130 OUT=vmbr0 SRC=2001:db8::1 DST=2001:db8::2 LEN=42 PROTO=TCP SPT=7000 DPT=22", "Proxmox", map[string]string{"timestamp": "2026-05-14T04:32:10-01:30", "action": "", "src_ip": "2001:db8::1"}},
		{"Non-firewall", "SRC=192.0.2.3 DST=192.0.2.5 PROTO=UDP", "Generic", map[string]string{"protocol": "UDP", "action": ""}},
		{"watch CSV", "Date,Time,Disposition,Source IP,Destination IP,Service,Source Interface,Destination Interface,Policy\n2026-01-02,03:04:05,Allow,192.0.2.1,198.51.100.1,https/tcp,Trusted,External,web", "WatchGuard", map[string]string{"src_ip": "192.0.2.1", "action": "Allow", "protocol": "tcp", "rule": "web"}},
		{"pipe", "vendor|action|src|dst\nFortinet|deny|192.0.2.1|198.51.100.2", "Fortinet", map[string]string{"action": "deny", "dst_ip": "198.51.100.2"}},
		{"SRX text", "RT_FLOW_SESSION_CREATE: session created 192.0.2.1/2211->198.51.100.3/80 example", "Juniper", map[string]string{"action": "CREATE", "dst_port": "80"}},
		{"ASA unknown body", "%ASA-svc-6-199008: Other event", "Cisco", map[string]string{"severity": "6", "message_id": "199008"}},
		{"ASA NAT", "Oct 10 2026 12:34:56 lab %ASA-6-305011: Built dynamic TCP translation from inside:192.0.2.1/1234 to outside:198.51.100.1/54321", "Cisco", map[string]string{"real_ip": "192.0.2.1", "mapped_port": "54321", "action": "Built", "timestamp": "Oct 10 2026 12:34:56"}},
		{"WatchGuard syslog", "<142>May 10 12:00:00 lab (2026-01-01T04:05:06) firewall[1]: msg_id=\"3000-0000\" fqdn_src_match=\"lab\" Allow LAN WAN 52 tcp 20 64 192.0.2.1 198.51.100.1 4545 443 offset 8 (web-01)", "WatchGuard", map[string]string{"src_ip": "192.0.2.1", "dst_port": "443", "timestamp": "2026-01-01T04:05:06", "protocol": "tcp", "action": "Allow", "rule": "web-01"}},
		{"WatchGuard ESP", "msg_id=\"3000-0000\" Allow Firebox External esp 192.0.2.2 198.51.100.1 duration=\"1\" (VPN-00)", "WatchGuard", map[string]string{"src_ip": "192.0.2.2", "dst_ip": "198.51.100.1", "protocol": "esp"}},
		{"SonicWall custom ID", "id=lab sn=A1 fw=192.0.2.5 m=1 src=192.0.2.1::X0 dst=198.51.100.2:443:X1:web.example.test", "SonicWall", map[string]string{"src_ip": "192.0.2.1", "dst_port": "443", "dst_interface": "X1", "dst_hostname": "web.example.test"}},
		{"Juniper APPTRACK", "RT_FLOW - APPTRACK_SESSION_CLOSE [junos source-address=\"192.0.2.1\" destination-address=\"198.51.100.1\"]", "Juniper", map[string]string{"src_ip": "192.0.2.1", "action": "CLOSE"}},
		{"CP GW", "<85>1 2026-01-01T10:00:00Z lab CP-GW - Log [Fields@1 src=\"192.0.2.1\" dst=\"198.51.100.1\"]", "Check Point", map[string]string{"src_ip": "192.0.2.1", "dst_ip": "198.51.100.1"}},
		{"PAN nonstandard suffix", pan + "THREAT" + network + "page,40000,web,medium,extra\"word,word\"", "Palo Alto", map[string]string{"src_ip": "192.0.2.3", "severity": "medium", "parse_warning": "nonstandard_csv_quotes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseEvents(t, tc.input+"\r\n")
			if len(got) != 1 {
				t.Fatalf("events=%d, expected 1", len(got))
			}
			e := got[0]
			if e.Vendor != tc.vendor {
				t.Errorf("vendor=%q, expected %q", e.Vendor, tc.vendor)
			}
			if e.Raw != tc.input[strings.LastIndex(tc.input, "\n")+1:] {
				t.Errorf("raw=%q", e.Raw)
			}
			for k, v := range tc.want {
				if e.Fields[k] != v {
					t.Errorf("%s=%q, expected %q", k, e.Fields[k], v)
				}
			}
		})
	}
}

func TestLines(t *testing.T) {
	for _, tc := range []struct {
		input, raw string
		line       int64
	}{
		{"src,dst,user\r\n192.0.2.1,198.51.100.1,\"a\r\nb\"\r\n192.0.2.2,198.51.100.2,c", "192.0.2.2,198.51.100.2,c", 4},
		{"\n[\n{\"src\":\"192.0.2.1\",\"info\":\"} \\\"\"},\r\n{\"src\":\"192.0.2.2\"}\n]", "{\"src\":\"192.0.2.2\"}", 4},
		{"{\"src\":\"192.0.2.1\"}\n\n{\"src\":\"192.0.2.2\"}", "{\"src\":\"192.0.2.2\"}", 3},
		{"{\n\"logs-count\":2,\n\"logs\":[{\"src\":\"192.0.2.1\"},\r\n{\"src\":\"192.0.2.2\"}],\n\"id\":9}", "{\"src\":\"192.0.2.2\"}", 4},
		{"{\n\"src\":\"192.0.2.1\"\n}\n{\n\"src\":\"192.0.2.2\"\n}", "{\n\"src\":\"192.0.2.2\"\n}", 4},
		{"<?xml version=\"1.0\"?>\n<response><log><logs><entry><src>192.0.2.1</src></entry>\n<entry logid=\"8\"><src>192.0.2.2</src></entry></logs></log></response>", "<entry logid=\"8\"><src>192.0.2.2</src></entry>", 3},
	} {
		got := parseEvents(t, tc.input)
		if len(got) != 2 || got[1].Line != tc.line || got[1].Raw != tc.raw || got[1].Fields["src_ip"] != "192.0.2.2" {
			t.Errorf("unexpected events: %+v", got)
		}
	}
}
func TestUTF16(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		var b bytes.Buffer
		if err := binary.Write(&b, order, utf16.Encode([]rune("\ufeffsrc,dst,text\r\n192.0.2.1,203.0.113.1,🧪á𝄞\r\n"))); err != nil {
			t.Fatal(err)
		}
		got := parseEvents(t, b.String())
		if len(got) != 1 || got[0].Fields["text"] != "🧪á𝄞" {
			t.Errorf("UTF-16 %v: %+v", order, got)
		}
	}
}

func TestFailures(t *testing.T) {
	for _, input := range []string{"\xff\xfeX", "\xfe\xff\xd8\x00", "src,dst\n\"unfinished", "[{},]", "[{", "<row>", "{\"bad\"", "CEF:0|bad", strings.Repeat("X", maxSize+1), strings.Repeat(" a=1", maxFields+1)} {
		if err := Parse(strings.NewReader(input), func(Event) error { return nil }); err == nil {
			t.Errorf("expected error %q", input[:min(len(input), 40)])
		}
	}
	stop := errors.New("stop")
	for _, input := range []string{forti + "\n" + forti, "[{},{}]", "<root><row/><row/></root>"} {
		calls := 0
		err := Parse(strings.NewReader(input), func(Event) error { calls++; return stop })
		if !errors.Is(err, stop) || calls != 1 {
			t.Errorf("stop %d %v", calls, err)
		}
	}
	if err := Parse(iotest.ErrReader(io.ErrUnexpectedEOF), func(Event) error { return nil }); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("reader error=%v", err)
	}
}
func BenchmarkParse(b *testing.B) {
	for name, line := range map[string]string{"Fortinet": forti, "PANquoted": pan + "TRAFFIC" + network + "88,56,32", "PAN": pan + "TRAFFIC" + strings.Replace(network, "\"Office, web\"", "Web", 1) + "88,56,32", "CSV": "src,dst,action,proto\n192.0.2.1,198.51.100.1,accept,6"} {
		b.Run(name, func(b *testing.B) {
			data := strings.Repeat(line+"\n", 2000)
			if head, body, ok := strings.Cut(line, "\n"); ok {
				data = head + "\n" + strings.Repeat(body+"\n", 2000)
			}
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				n := 0
				err := Parse(strings.NewReader(data), func(Event) error { n++; return nil })
				if err != nil || n != 2000 {
					b.Fatal(fmt.Errorf("records=%d: %v", n, err))
				}
			}
		})
	}
}
