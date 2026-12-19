package rules_test

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Luzvader/LogAnalysis-GUI/internal/firewall"
	"github.com/Luzvader/LogAnalysis-GUI/internal/rules"
)

// SigmaHQ/sigma revision 9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072.
// Original DRL 1.1 rules stay outside the repository. See docs/DETECCIONES.md.
func TestSigmaHQ(t *testing.T) {
	dir := os.Getenv("LOGANALYSIS_SIGMAHQ")
	if dir == "" {
		t.Skip("se requiere LOGANALYSIS_SIGMAHQ para probar los YAML de SigmaHQ")
	}
	const logs = `devid=FGT logid=01 action=Add cfgpath="firewall.policy"
devid=FGT logid=01 action=Add cfgpath="firewall.address"
devid=FGT logid=01 action=Add cfgpath="system.admin"
devid=FGT logid=01 action=Edit cfgpath="vpn.ssl.settings"
devid=FGT logid=01 action=Add cfgpath="user.local"
devid=FGT logid=01 action=Add cfgpath="vpn.ssl.web.portal"
devid=FGT logid=01 action=Edit cfgpath="user.group"
devid=FGT logid=01 action=Edit cfgpath="firewall.policy"
devid=FGT logid=01 action=Add cfgpath="user.group"
devid=FGT logid=01 action=Add
devid=FGT logid=02 action=ACCEPT dstport=80
devid=FGT logid=02 action=deny dstport=80
devid=FGT logid=02 action=accept dstport=443
devid=FGT logid=02 blocked=false dstport=23
devid=FGT logid=02 blocked=true dstport=23`
	for _, tc := range []struct {
		name, digest string
		want         []int64
	}{
		// Marco Pedrinazzi (@pedrinazziM), InTheCyber.
		{"fortinet_fortigate_new_firewall_policy_added", "574489869fe6cb66a267b1e88df2a8c0b922d65bf86387c140d9a4abeca646fa", []int64{1}},
		{"fortinet_fortigate_new_firewall_address_object", "d08b17d74bde4ea8851f9625c80ab9fd7151ca9e3fc39617041b135ae52070c9", []int64{2}},
		{"fortinet_fortigate_new_admin_account_created", "606fecee1216c4d72cb6ca86ba9c743ad35278298f581c2c15cd06d81a3827ec", []int64{3}},
		{"fortinet_fortigate_vpn_ssl_settings_modified", "51010c6c5f825b6c6094bc010884811230be7e153c83721b1c9121e0297d5c00", []int64{4}},
		{"fortinet_fortigate_new_local_user_created", "14ecf080862c224eceb6562e42ef85f02ed6d471b683218e1fe534e35336da0f", []int64{5}},
		{"fortinet_fortigate_new_vpn_ssl_web_portal", "7b5ae0c2f0d5d8ec9edb344cb0ab55fc11b3fb1be77143eb78e5e4cc9142c0f0", []int64{6}},
		{"fortinet_fortigate_user_group_modified", "c940180e28e1640e6ec2e359c456aaf6d04b2424c41c0050984c3a19dd5f0934", []int64{7}},
		// Alexandr Yampolskyi, SOC Prime, Tim Shelton.
		{"net_firewall_cleartext_protocols", "d703463915f669fbda8bd612cb01181e549f0bc42e2cdd0fe8b1f5d8cc0a38c8", []int64{11, 14}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, tc.name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != tc.digest {
				t.Fatalf("SHA-256 %s, expected %s", got, tc.digest)
			}
			run, err := rules.Compile("sigma", string(data))
			if err != nil {
				t.Fatal(err)
			}
			var matches []int64
			err = firewall.Parse(strings.NewReader(logs), func(event firewall.Event) error {
				ok, e := run(event.Raw, event.Fields)
				if ok {
					matches = append(matches, event.Line)
				}
				return e
			})
			if err != nil || !slices.Equal(matches, tc.want) {
				t.Fatalf("lines %v, want %v, err %v", matches, tc.want, err)
			}
		})
	}
}
