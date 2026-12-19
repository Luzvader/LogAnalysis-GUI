package rules_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Luzvader/LogAnalysis-GUI/internal/firewall"
	"github.com/Luzvader/LogAnalysis-GUI/internal/rules"
)

// Each line has either one expected match or none. Test every rule against
// every parsed event so that missing fields cannot satisfy negative filters.
func TestPublicSigmaFirewall(t *testing.T) {
	const (
		cleartext = "net_firewall_cleartext_protocols"
		rdp       = "zeek_rdp_public_listener"
		callback  = "net_dns_external_service_interaction_domains"
		mining    = "net_dns_pua_cryptocoin_mining_xmr"
		wildcard  = "net_dns_wildcard_dns_service"
		paste     = "proxy_raw_paste_service_access"
		miner     = "proxy_ua_cryptominer"
		rclone    = "proxy_ua_rclone"
		webdav    = "zeek_http_webdav_put_request"
	)
	cases := []struct{ want, log string }{
		{cleartext, "action=accept dstport=23"},
		{cleartext, "action=ALLOW dstport=80"},
		{cleartext, "action=pass dst_port=3306"},
		{cleartext, "blocked=false dstport=8080"},
		{"", "action=2 dstport=80"},
		{"", "action=deny blocked=false dstport=80"},
		{"", "action=allow dstport=443"},
		{"", "blocked=true dstport=21"},
		{rdp, "srcip=198.51.100.4 dstport=3389 proto=6 action=allow"},
		{rdp, "srcip=198.51.100.4 dstport=3389 protocol=6 action=allow"},
		{rdp, "srcip=198.51.100.4 dstport=3389 protocol=17 action=accept"},
		{"", "srcip=::ffff:10.0.0.5 dstport=3389 proto=6 action=allow"},
		{rdp, "srcip=2001:db8::8 dstport=3389 proto=17 action=permit"},
		{"", "srcip=192.168.10.1 dstport=3389 proto=6 action=allow"},
		{"", "srcip=fc00::5 dstport=3389 proto=6 action=allow"},
		{"", "srcip=198.51.100.4 dstport=3389 proto=6 action=deny"},
		{"", "srcip=198.51.100.4 dstport=3389 action=allow"},
		{"", "dstport=3389 proto=6 action=allow"},
		{"", "src_ip=unknown dstport=3389 proto=6 action=allow"},
		{callback, "devid=FGT logid=01 qname=test.oastify.com"},
		{callback, "dns.question.name=TEST.OASTIFY.COM."},
		{callback, "query=requestrepo.com."},
		{"", "query=polling.oastify.com."},
		{"", "query=test.oastify.com.invalid."},
		{"", "hostname=test.oastify.com"},
		{mining, "dns_query=pool.supportxmr.com"},
		{"", "query=pool.example.com"},
		{wildcard, "query=dev.nip.io"},
		{wildcard, "qname=dev.sslip.io."},
		{"", "qname=dev.sslip.io.invalid."},
		{"", "query=notnip.io."},
		{paste, "url_filename=pastebin.com/raw/test"},
		{paste, "c-uri=https://www.pastebin.com/raw/test"},
		{"", "url=https://pastebin.com/help"},
		{miner, `devid=FGT logid=01 agent="XMRig 6.0"`},
		{miner, "c-useragent=ccminer"},
		{"", "agent=ccminer"},
		{rclone, "user_agent=rclone/v1.0"},
		{rclone, "http.user_agent=rclone/v1.1"},
		{"", "user_agent=not-rclone/v1.0"},
		{webdav, "user_agent=WebDAV method=PUT dstip=203.0.113.1"},
		{webdav, "user_agent=WebDAV httpmethod=put dstip=2001:db8::9"},
		{"", "user_agent=WebDAV method=PUT dstip=10.4.0.1"},
		{"", "user_agent=WebDAV method=PUT dstip=fe80::8"},
		{"", "user_agent=WebDAV method=PUT dstip=::ffff:192.168.10.8"},
		{"", "user_agent=WebDAV method=PUT"},
		{"", "user_agent=WebDAV method=PUT dst_ip=invalid"},
		{"", "user_agent=WebDAV method=GET dstip=203.0.113.1"},
	}
	var logs []string
	for _, tc := range cases {
		logs = append(logs, tc.log)
	}
	for _, name := range []string{cleartext, rdp, callback, mining, wildcard, paste, miner, rclone, webdav} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "localrules", "public", "sigma", name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			run, err := rules.Compile("sigma", string(data))
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			err = firewall.Parse(strings.NewReader(strings.Join(logs, "\n")), func(event firewall.Event) error {
				tc := cases[n]
				n++
				ok, err := run(event.Raw, event.Fields)
				if event.Raw != tc.log || ok != (tc.want == name) {
					t.Errorf("line %d %q matched %v, want %q", n, event.Raw, ok, tc.want)
				}
				return err
			})
			if err != nil || n != len(cases) {
				t.Fatalf("parsed %d/%d, err %v", n, len(cases), err)
			}
		})
	}
}
