package firewall

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFortiGateDataset(t *testing.T) {
	type event struct {
		line   int64
		fields map[string]string
		absent []string
	}
	for _, fixture := range []struct {
		name string
		want []event
	}{
		{
			"fortios.txt",
			[]event{
				{1, map[string]string{"subtype": "forward", "timestamp": "2026-02-13T09:35:06+05:30", "eventtime": "1770955506123456789", "action": "close", "protocol": "tcp", "src_ip": "192.0.2.10", "dst_ip": "198.51.100.10", "src_port": "51000", "dst_port": "443", "transip": "203.0.113.10", "transport": "61000", "rule": "Lab web", "bytes": "400"}, nil},
				{2, map[string]string{"timestamp": "2026-02-12T23:05:07-05:00", "action": "deny", "protocol": "icmpv6", "src_ip": "2001:db8:1::10", "dst_ip": "2001:db8:2::10", "bytes": "0"}, []string{"src_port", "dst_port"}},
				{3, map[string]string{"subtype": "system", "action": "login", "user": "lab-admin", "status": "success", "timestamp": "2026-02-13T04:05:08+00:00"}, []string{"protocol", "dst_port"}},
				{4, map[string]string{"subtype": "vpn", "action": "tunnel-up", "remip": "192.0.2.30", "timestamp": "2026-02-13T04:05:09Z"}, []string{"src_ip", "dst_ip"}},
				{5, map[string]string{"subtype": "dns", "timestamp": "2026-02-13T04:05:10.123456789Z", "qtype": "AAAA", "query": "resolver.example.", "protocol": "udp", "dst_port": "53"}, []string{"action", "url"}},
				{6, map[string]string{"subtype": "webfilter", "action": "blocked", "method": "GET", "user_agent": "Lab Browser/1.0", "url": "https://web.example/report?view=summary", "msg": "Lab policy blocked \"reports\""}, []string{"query"}},
				{7, map[string]string{"FTNTFGTsubtype": "ips", "timestamp": "2026-02-13T04:05:12Z", "action": "reset", "protocol": "tcp", "src_ip": "192.0.2.70", "dst_port": "443", "rule": "9"}, nil},
				{8, map[string]string{"subtype": "app-ctrl", "app": "Lab Client", "appcat": "Web.Client", "action": "pass", "hostname": "client.example"}, []string{"query"}},
			},
		},
		{
			"fortios.csv",
			[]event{
				{2, map[string]string{"timestamp": "2026-02-13T09:35:06+05:30", "action": "close", "action.2": "reviewed", "url": "https://web.example/?a=1,b=2", "msg": "Closed, with note"}, nil},
				{3, map[string]string{"date": "2026-02-13", "time": "", "timestamp": "2026-02-13T04:05:07.123456789Z", "src_ip": "2001:db8:1::10", "action": "deny", "protocol": "icmpv6"}, []string{"dst_port"}},
				{4, map[string]string{"date": "", "time": "04:05:10", "timestamp": "2026-02-13T04:05:10Z", "action": "", "query": "resolver.example.", "protocol": "udp"}, nil},
				{5, map[string]string{"timestamp": "2026-02-13T04:05:11+00:00", "method": "GET", "msg": "Line A\nLine \"B\""}, []string{"query"}},
				{7, map[string]string{"timestamp": "2026-02-13", "action": "tunnel-up"}, []string{"src_ip", "dst_ip"}},
				{8, map[string]string{"subtype": "system", "action": "login", "src_ip": "192.0.2.20"}, []string{"timestamp", "dst_port"}},
			},
		},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "fortigate", fixture.name))
			if err != nil {
				t.Fatal(err)
			}
			events := parseEvents(t, string(data))
			if len(events) != len(fixture.want) {
				t.Fatalf("got %d events, want %d", len(events), len(fixture.want))
			}
			for i, want := range fixture.want {
				got := events[i]
				if got.Vendor != "Fortinet" || got.Line != want.line {
					t.Errorf("event %d: got vendor %q at line %d, want Fortinet at line %d", i+1, got.Vendor, got.Line, want.line)
				}
				for key, value := range want.fields {
					if actual, ok := got.Fields[key]; !ok || actual != value {
						t.Errorf("line %d: %s = %q (present %t), want %q", want.line, key, actual, ok, value)
					}
				}
				for _, key := range want.absent {
					if value, ok := got.Fields[key]; ok {
						t.Errorf("line %d: unexpected %s = %q", want.line, key, value)
					}
				}
			}
		})
	}
}
