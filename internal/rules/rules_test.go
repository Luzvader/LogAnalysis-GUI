package rules

import (
	"strings"
	"testing"
)

func TestAuthors(t *testing.T) {
	if got := Authors("sigma", "\ufeffauthor: 'Team A, Team B'\n"); got != "Team A, Team B" {
		t.Fatal(got)
	}
	const source = `rule A { meta: author = "Original" condition: 1 }
rule B { meta: author = "Original" condition: 1 }
rule C { meta: author = "Another" condition: 1 }`
	if got := Authors("yara", source); got != "Original, Another" {
		t.Fatal(got)
	}
}

func TestRules(t *testing.T) {
	record := "src=192.0.2.7 dstport=443 action=DENY"
	fields := map[string]string{
		"vendor": "Fortinet", "src_ip": "192.0.2.7", "dst_port": "443",
		"action": "DENY", "note": "a*b", "empty": "", "verdict": "deny",
	}
	for _, tt := range []struct {
		name, kind, source string
		match              bool
	}{
		{"Sigma", "sigma", `title: Denegación
logsource: {category: firewall}
detection:
  selection:
    action: [deny, drop, block, denied]
  condition: selection`, true},
		{"Network", "sigma", `detection:
  sel1: {src_ip|cidr: 192.0.2.0/24, dst_port: 443}
  sel2: {vendor|startswith: Forti}
  filter: {action: allow}
  condition: all of sel* and not filter`, true},
		{"Numbers", "sigma", `detection: {a: {dst_port|gt: 500}, condition: a}`, false},
		{"Different", "sigma", `detection: {a: {action|neq: [allow, drop], dst_port|neq: 53}, condition: a}`, true},
		{"Excluded", "sigma", `detection: {a: {action|neq: [allow, deny]}, condition: a}`, false},
		{"MissingDifferent", "sigma", `detection: {a: {unknown|neq: deny}, condition: a}`, false},
		{"FieldRef", "sigma", `detection: {a: {verdict|fieldref: action}, condition: a}`, true},
		{"FieldRefDifferent", "sigma", `detection: {a: {action|fieldref|neq: vendor}, condition: a}`, true},
		{"FieldRefMissing", "sigma", `detection: {a: {action|fieldref|neq: unknown}, condition: a}`, false},
		{"Cased", "sigma", `detection: {a: {action|cased: 'D*', vendor|contains|cased: Fort}, condition: a}`, true},
		{"CaseMismatch", "sigma", `detection: {a: {action|cased: 'd*'}, condition: a}`, false},
		{"CasedExact", "sigma", `detection: {a: {action|cased: deny}, condition: a}`, false},
		{"Missing", "sigma", `detection: {a: {empty: '', extra: null}, condition: a}`, true},
		{"Empty", "sigma", `detection: {a: {extra: ''}, condition: a}`, false},
		{"Exists", "sigma", `detection: {a: {empty|exists: true, extra|exists: false}, condition: a}`, true},
		{"Regex", "sigma", `detection: {a: {raw|re|i: 'action=deny$'}, condition: a}`, true},
		{"Wildcard", "sigma", `detection: {a: {action: 'd?n*', note: 'a\*b'}, condition: a}`, true},
		{"FieldsAll", "sigma", `detection: {a: {raw|contains|all: [deny, missing]}, condition: a}`, false},
		{"KeywordsAll", "sigma", `detection: {a: {'|all': ['PORT', 'deny']}, condition: a}`, true},
		{"Them", "sigma", `detection: {a: [allow, deny], _other: [bad], condition: all of them}`, true},
		{"Conditions", "sigma", `detection: {a: [{action: drop}, {action: deny}], b: [missing], condition: [b, a]}`, true},
		{"YARA", "yara", `rule Bloqueo { strings: $d = "deny" nocase $b = "block" nocase condition: any of them }`, true},
		{"YARAAll", "yara", `rule Bloqueo { strings: $d = "deny" $b = "src" condition: all of them }`, false},
		{"YARAPrefix", "yara", `rule Ejemplo { strings: $foo1 = "src" $foo2 = "DENY" condition: all of ($foo*) }`, true},
		{"YARABytes", "yara", `rule Ejemplo { strings: $s = {73 72 63} condition: $s at 0 and filesize < 100 }`, true},
		{"YARARegex", "yara", `rule Ejemplo { strings: $s = /dstport=[0-9]+/ condition: $s }`, true},
		{"YARAMultiple", "yara", `rule Permitir { strings: $a = "ALLOW" condition: $a }
rule Denegar { strings: $a = "DENY" condition: $a }`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			match, err := Compile(tt.kind, tt.source)
			if err != nil {
				t.Fatal(err)
			}
			got, err := match(record, fields)
			if err != nil || got != tt.match {
				t.Errorf("match = %t, %v, want %t", got, err, tt.match)
			}
			if got, err := match("", nil); err != nil || got {
				t.Errorf("empty event = %t, %v", got, err)
			}
		})
	}
}

func TestRejectInvalid(t *testing.T) {
	for kind, samples := range map[string][]string{
		"unknown": {"test"},
		"sigma": {
			"", "{}", strings.Repeat("x", 65537), "detection: {a: [x]}",
			"detection: {a: [x], condition: not missing}",
			"detection: {a: [x], condition: all of missing*}",
			"detection: {a: [x], condition: a, timeframe: 1h}",
			"detection: {a: {}, condition: a}",
			"detection: {a: [x], a: [y], condition: a}",
			"detection: {a: [x], condition: a}\n---\ntitle: ignored",
			"detection: {a: {action|unknown: deny}, condition: a}",
			"detection: {a: {action: [deny, null]}, condition: a}",
			"detection: {a: {action|neq: null}, condition: a}",
			"detection: {a: {action|fieldref: ''}, condition: a}",
			"detection: {a: {action|fieldref: 42}, condition: a}",
			"detection: {a: {action|re: '['}, condition: a}",
			"detection: {a: {src_ip|cidr: invalid}, condition: a}",
			"detection: {a: {dst_port|gt: ABC}, condition: a}",
			"detection: {a: [x], condition: 'a | count() > 5'}",
			"detection: {a: [x], condition: 'a or'}",
		},
		"yara": {
			"// no rule", "include \"test\"", "import \"pe\"",
			`rule Ejemplo { strings: $a = "text" wide condition: $a }`,
			`rule Ejemplo { strings: $a = "" condition: $a }`,
			`rule Ejemplo { strings: $a = "text" condition: not $b }`,
			`rule Ejemplo { strings: $a = "text" condition: all of ($b*) }`,
			`rule Ejemplo { strings: $a = "text" condition: something(1) }`,
			`rule Ejemplo { condition: 1 } rule Ejemplo { condition: 1 }`,
		},
	} {
		for _, source := range samples {
			if match, err := Compile(kind, source); err == nil || match != nil {
				t.Errorf("accepted %s %.100q", kind, source)
			}
		}
	}
}

func TestLargeEvent(t *testing.T) {
	match, err := Compile("yara", `rule Ejemplo { strings: $a = "x" condition: $a }`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := match(strings.Repeat("x", 2<<20+1), nil); err == nil {
		t.Error("expected explicit size error")
	}
	match, err = Compile("yara", `rule Ejemplo { strings: $a = /action=[A-Z]+/ condition: $a }`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := match(strings.Repeat("x", 513), nil); err == nil {
		t.Error("expected explicit regex size error")
	}
}
