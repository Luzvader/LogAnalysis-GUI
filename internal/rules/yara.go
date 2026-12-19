package rules

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sansecio/yargo/ast"
	"github.com/sansecio/yargo/parser"
	"github.com/sansecio/yargo/scanner"
)

// Yargo accepts "any of" but not the equivalent "1 of". Consume comments,
// quoted strings and regexes (including their classes) as indivisible tokens.
var yaraOneOf = regexp.MustCompile(`(?s)//[^\n]*|/\*.*?\*/` +
	`|"(?:\\.|[^"\\])*"` +
	`|/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\[])*/` +
	`|\b1\s+of\s+(?:them\b|\()`)

func parseYARA(source string) (*ast.RuleSet, error) {
	if strings.Contains(source, "1") {
		source = yaraOneOf.ReplaceAllStringFunc(source, func(token string) string {
			if token[0] == '1' {
				return "any" + token[1:]
			}
			return token
		})
	}
	return parser.New().Parse(source)
}

func compileYARA(source string) (matcher, error) {
	set, err := parseYARA(source)
	if err != nil {
		return nil, err
	}
	if len(set.Rules) == 0 {
		return nil, errors.New("falta la regla YARA")
	}
	if len(set.Warnings) > 0 {
		return nil, errors.New(set.Warnings[0])
	}
	names := make(map[string]bool)
	for _, rule := range set.Rules {
		if names[rule.Name] {
			return nil, fmt.Errorf("regla YARA duplicada %q", rule.Name)
		}
		names[rule.Name] = true
		ids := make(map[string]bool)
		for _, s := range rule.Strings {
			if ids[s.Name] && s.Name != "$" {
				return nil, fmt.Errorf("cadena duplicada %s", s.Name)
			}
			ids[s.Name] = true
			if text, ok := s.Value.(ast.TextString); ok && text.Value == "" {
				return nil, fmt.Errorf("cadena vacía %s", s.Name)
			}
			if s.Modifiers.Base64 {
				return nil, errors.New("base64 no admitido en reglas de texto")
			}
		}
		if err := validateYARA(rule.Condition, ids); err != nil {
			return nil, fmt.Errorf("%s: %w", rule.Name, err)
		}
	}
	rules, err := scanner.Compile(set)
	if err != nil {
		return nil, err
	}
	patterns, regex := rules.Stats()
	return func(raw string, _ map[string]string) (bool, error) {
		// Yargo verifies regexes within 512 bytes on either side of a candidate.
		if regex > 0 && len(raw) > 512 {
			return false, errors.New("evento de más de 512 bytes con regex o hexadecimal complejo YARA. Use cadenas literales o Sigma raw|re")
		}
		// Bound the number of overlapping hits retained by ScanMem.
		if len(raw) > (2<<20)/max(1, patterns) {
			return false, errors.New("evento demasiado grande para el número de patrones YARA")
		}
		var matches scanner.MatchRules
		err := rules.ScanMem([]byte(raw), 0, time.Second, &matches)
		return len(matches) > 0, err
	}, nil
}

// The scanner treats unknown references as false, which could invert a negation.
func validateYARA(expr ast.Expr, ids map[string]bool) error {
	var pattern string
	switch e := expr.(type) {
	case ast.IntLit, ast.Filesize:
		return nil
	case ast.StringRef:
		if !ids[e.Name] || e.Name == "$" {
			return fmt.Errorf("cadena no definida %q", e.Name)
		}
		return nil
	case ast.BinaryExpr:
		if err := validateYARA(e.Left, ids); err != nil {
			return err
		}
		return validateYARA(e.Right, ids)
	case ast.AtExpr:
		if _, ok := e.Pos.(ast.IntLit); !ok {
			return errors.New("at requiere una posición entera literal")
		}
		return validateYARA(e.Ref, ids)
	case ast.NotExpr:
		return validateYARA(e.Inner, ids)
	case ast.ParenExpr:
		return validateYARA(e.Inner, ids)
	case ast.AnyOf:
		pattern = e.Pattern
	case ast.AllOf:
		pattern = e.Pattern
	default:
		return fmt.Errorf("expresión YARA no admitida %T", e)
	}
	for id := range ids {
		if pattern == "them" || strings.HasPrefix(id, strings.TrimSuffix(pattern, "*")) {
			return nil
		}
	}
	return fmt.Errorf("sin cadenas para %q", pattern)
}
