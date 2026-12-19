package rules_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Luzvader/LogAnalysis-GUI/internal/rules"
)

func TestPublicYARAFirewall(t *testing.T) {
	tests := []struct{ want, raw string }{
		{"servu", "action=deny dstip=98.176.196.89 dstport=443"},
		{"servu", "src=97.77.97.58:22"},
		{"", "srcip=198.176.196.89"},
		{"tg3390", "qname=API.APIGMAIL.COM."},
		{"tg3390", "sni=backup.darkhero.org"},
		{"", "hostname=notapigmail.com"},
		{"stratum", "url=stratum+tcp://pool.example.org"},
		{"stratum", "url=STRATUM+UDP://pool.example.org"},
		{"", "url=https://pool.example.org/stratum"},
		{"jndi", "url=/Deserialization/URLDNS/"},
		{"", "body=<html path=/Deserialization/URLDNS/"},
		{"screenconnect", "proxy GET /SetupWizard.aspx/ HTTP/1.1"},
		{"screenconnect", "proxy POST /SetupWizard.aspx/ HTTP/1.1"},
		{"", "proxy GET /SetupWizard.aspx HTTP/1.1"},
		{"", "action=pass dstip=192.0.2.3 proto=6"},
	}
	for _, name := range []string{"servu", "tg3390", "stratum", "jndi", "screenconnect"} {
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "localrules", "public", "yara", name+".yar"))
			if err != nil {
				t.Fatal(err)
			}
			author := "Florian Roth (Nextron Systems)"
			if name == "screenconnect" {
				author = "Huntress DE&TH Team (modified by Florian Roth)"
			}
			if got := rules.Authors("yara", string(b)); got != author {
				t.Fatalf("author = %q, want %q", got, author)
			}
			match, err := rules.Compile("yara", string(b))
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range tests {
				// Place the interesting text beyond Yargo's 512-byte regex window.
				raw := "note=" + strings.Repeat("x", 1024) + " " + tc.raw
				got, err := match(raw, nil)
				if err != nil || got != (name == tc.want) {
					t.Errorf("%s matched = %v, %v, want %q", tc.raw, got, err, tc.want)
				}
			}
		})
	}
}

func TestYARAOneOf(t *testing.T) {
	const source = `rule OnlyOne {
		meta: author = "1 of them"
		strings:
			$x1 = "literal \"1 of them\""
			$x2 = /marker[/]1 of them/
			$skip = "ignore"
		condition:
			/* "1 of them */ 1 of ($x*) and // "1 of them
			not 1 of ($skip*)
	}`
	if got := rules.Authors("yara", source); got != "1 of them" {
		t.Fatalf("unexpected author %q", got)
	}
	match, err := rules.Compile("yara", source)
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]bool{
		`literal "1 of them"`: true, "marker/1 of them": true,
		`literal "any of them"`: false, "marker/any of them": false,
		"ignore marker/1 of them": false,
	} {
		if got, err := match(raw, nil); err != nil || got != want {
			t.Errorf("%q matched = %v, %v, want %v", raw, got, err, want)
		}
	}
	for _, condition := range []string{"11 of them", "1 of ($missing*)"} {
		if _, err := rules.Compile("yara", `rule Bad { strings: $d = "deny" condition: `+condition+" }"); err == nil {
			t.Errorf("accepted %q", condition)
		}
	}
}
