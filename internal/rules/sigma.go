package rules

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"

	sigma "github.com/bradleyjkemp/sigma-go"
	"gopkg.in/yaml.v3"
)

type predicate func(string, map[string]string) bool

func combine(all bool, tests []predicate) (predicate, error) {
	if len(tests) == 0 {
		return nil, errors.New("selección Sigma vacía")
	}
	if len(tests) == 1 {
		return tests[0], nil
	}
	return func(raw string, fields map[string]string) bool {
		for _, test := range tests {
			if test(raw, fields) != all {
				return !all
			}
		}
		return all
	}, nil
}

func list(v any) []any {
	if values, ok := v.([]any); ok {
		return values
	}
	return []any{v}
}

func compileSigma(source string) (matcher, error) {
	var rule map[string]any
	decoder := yaml.NewDecoder(strings.NewReader(source))
	if err := decoder.Decode(&rule); err != nil {
		return nil, err
	}
	if decoder.Decode(new(yaml.Node)) != io.EOF {
		return nil, errors.New("se admite un único documento YAML")
	}
	detection, ok := rule["detection"].(map[string]any)
	if !ok || detection["condition"] == nil {
		return nil, errors.New("falta detection.condition en la regla Sigma")
	}
	for _, k := range []string{"correlation", "filter", "action"} {
		if _, ok := rule[k]; ok {
			return nil, fmt.Errorf("directiva Sigma no admitida %q", k)
		}
	}
	selections := make(map[string]predicate)
	for name, search := range detection {
		if name == "condition" {
			continue
		}
		if name == "timeframe" {
			return nil, errors.New("las reglas Sigma se evalúan por evento, sin timeframe")
		}
		var alternatives []predicate
		for _, item := range list(search) {
			values, _ := item.(map[string]any)
			if keyword, ok := item.(string); ok {
				if _, isList := search.([]any); !isList {
					return nil, fmt.Errorf("%s: las palabras clave requieren una lista", name)
				}
				values = map[string]any{"raw|contains": keyword}
			}
			var fields []predicate
			for key, value := range values {
				test, err := sigmaField(key, value)
				if err != nil {
					return nil, fmt.Errorf("%s.%s: %w", name, key, err)
				}
				fields = append(fields, test)
			}
			test, err := combine(true, fields)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			alternatives = append(alternatives, test)
		}
		test, err := combine(false, alternatives)
		if err != nil {
			return nil, err
		}
		selections[name] = test
	}
	var conditions []predicate
	for _, item := range list(detection["condition"]) {
		expr, ok := item.(string)
		if !ok || len(expr) > 2048 {
			return nil, errors.New("condition requiere texto de hasta 2048 bytes")
		}
		c, err := sigma.ParseCondition(expr)
		if err != nil {
			return nil, err
		}
		if c.Aggregation != nil {
			return nil, errors.New("no se admiten agregaciones Sigma")
		}
		test, err := sigmaCondition(c.Search, selections)
		if err != nil {
			return nil, err
		}
		conditions = append(conditions, test)
	}
	test, err := combine(false, conditions)
	if err != nil {
		return nil, err
	}
	return func(raw string, fields map[string]string) (bool, error) {
		return test(raw, fields), nil
	}, nil
}

func sigmaCondition(expr sigma.SearchExpr, selections map[string]predicate) (predicate, error) {
	var all bool
	var pattern string
	var sub []sigma.SearchExpr
	switch e := expr.(type) {
	case sigma.SearchIdentifier:
		if selections[e.Name] == nil {
			return nil, fmt.Errorf("selección desconocida %q", e.Name)
		}
		return selections[e.Name], nil
	case sigma.Not:
		test, err := sigmaCondition(e.Expr, selections)
		if err != nil {
			return nil, err
		}
		return func(r string, f map[string]string) bool { return !test(r, f) }, nil
	case sigma.And:
		sub, all = e, true
	case sigma.Or:
		sub = e
	case sigma.AllOfThem:
		pattern, all = "*", true
	case sigma.OneOfThem:
		pattern = "*"
	case sigma.AllOfPattern:
		pattern, all = e.Pattern, true
	case sigma.OneOfPattern:
		pattern = e.Pattern
	default:
		return nil, fmt.Errorf("condición Sigma no admitida %T", e)
	}
	var tests []predicate
	if pattern != "" {
		for name, test := range selections {
			if ok, _ := path.Match(pattern, name); ok && !strings.HasPrefix(name, "_") {
				tests = append(tests, test)
			}
		}
	}
	for _, child := range sub {
		test, err := sigmaCondition(child, selections)
		if err != nil {
			return nil, err
		}
		tests = append(tests, test)
	}
	return combine(all, tests)
}

func lookup(name, raw string, fields map[string]string) (string, bool) {
	if name == "raw" {
		return raw, true
	}
	v, ok := fields[name]
	return v, ok
}

func sigmaField(key string, value any) (predicate, error) {
	if key == "|all" {
		key = "raw|contains|all"
	}
	all := strings.HasSuffix(key, "|all")
	name, mod, hasMod := strings.Cut(strings.TrimSuffix(key, "|all"), "|")
	if name == "" || (hasMod && mod == "") {
		return nil, errors.New("nombre de campo o modificador vacío")
	}
	if all && len(list(value)) < 2 {
		return nil, errors.New("all requiere al menos dos valores")
	}
	different := mod == "neq" || mod == "fieldref|neq"
	if mod == "neq" {
		mod = ""
	}
	var tests []predicate
	for _, v := range list(value) {
		if v == nil && (value != nil || different) {
			return nil, errors.New("null requiere una selección independiente sin modificadores")
		}
		if mod == "fieldref" || mod == "fieldref|neq" {
			ref, ok := v.(string)
			if !ok || strings.TrimSpace(ref) == "" {
				return nil, errors.New("fieldref requiere un nombre de campo")
			}
			tests = append(tests, func(raw string, fields map[string]string) bool {
				left, hasLeft := lookup(name, raw, fields)
				right, hasRight := lookup(ref, raw, fields)
				return hasLeft && hasRight && strings.EqualFold(left, right) != different
			})
			continue
		}
		check, err := sigmaValue(mod, v)
		if err != nil {
			return nil, err
		}
		tests = append(tests, func(raw string, fields map[string]string) bool {
			actual, exists := lookup(name, raw, fields)
			if different {
				return exists && !check(actual, true)
			}
			return check(actual, exists)
		})
	}
	// A list with neq excludes every listed value.
	return combine(all || different, tests)
}

func sigmaValue(mod string, value any) (func(string, bool) bool, error) {
	if value == nil && mod == "" {
		return func(_ string, exists bool) bool { return !exists }, nil
	}
	switch value.(type) {
	case string, int, int64, uint64, bool:
	default:
		return nil, fmt.Errorf("valor Sigma no admitido %T", value)
	}
	wanted := fmt.Sprint(value)
	switch mod {
	case "exists":
		want, ok := value.(bool)
		if !ok {
			return nil, errors.New("exists requiere true o false")
		}
		return func(_ string, exists bool) bool { return exists == want }, nil
	case "cidr":
		prefix, err := netip.ParsePrefix(wanted)
		if err != nil {
			return nil, err
		}
		return func(s string, _ bool) bool {
			addr, err := netip.ParseAddr(s)
			// A mapped IPv4 address can match both an explicit IPv6 prefix
			// and its native IPv4 network, including private exclusions.
			return err == nil && (prefix.Contains(addr) || addr.Is4In6() && prefix.Contains(addr.Unmap()))
		}, nil
	case "gt", "gte", "lt", "lte":
		n, err := strconv.ParseInt(wanted, 10, 64)
		if err != nil {
			return nil, err
		}
		return func(s string, _ bool) bool {
			x, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return false
			}
			switch mod {
			case "gt":
				return x > n
			case "gte":
				return x >= n
			case "lt":
				return x < n
			default:
				return x <= n
			}
		}, nil
	case "":
		if !strings.ContainsAny(wanted, "\\*?") {
			return func(s string, exists bool) bool { return exists && strings.EqualFold(s, wanted) }, nil
		}
		fallthrough
	case "contains", "startswith", "endswith", "cased", "contains|cased", "startswith|cased", "endswith|cased":
		wanted = sigmaPattern(wanted, mod)
	case "re", "re|i", "re|m", "re|s":
		if mod != "re" {
			wanted = "(?" + mod[3:] + ")" + wanted
		}
	default:
		return nil, fmt.Errorf("modificador Sigma no admitido %q", mod)
	}
	re, err := regexp.Compile(wanted)
	if err != nil {
		return nil, err
	}
	return func(s string, exists bool) bool { return exists && re.MatchString(s) }, nil
}

func sigmaPattern(text, mod string) string {
	var b strings.Builder
	if mod == "cased" || strings.HasSuffix(mod, "|cased") {
		b.WriteString("(?s)")
		mod = strings.TrimSuffix(strings.TrimSuffix(mod, "cased"), "|")
	} else {
		b.WriteString("(?is)")
	}
	if mod == "" || mod == "startswith" {
		b.WriteByte('^')
	}
	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			if runes[i] == '\\' && i+1 < len(runes) && strings.ContainsRune("\\*?", runes[i+1]) {
				i++
			}
			b.WriteString(regexp.QuoteMeta(string(runes[i])))
		}
	}
	if mod == "" || mod == "endswith" {
		b.WriteByte('$')
	}
	return b.String()
}
