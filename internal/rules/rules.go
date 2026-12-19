// Package rules matches local Sigma and YARA detections against one event at a time.
package rules

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

type matcher = func(raw string, fields map[string]string) (bool, error)

// Authors reads credits from the rule itself, independently of its editable case name.
// For a multi-rule YARA file, Run reports the union so we credit all authors.
func Authors(kind, source string) string {
	source = strings.TrimPrefix(source, "\ufeff")
	switch strings.ToLower(kind) {
	case "sigma":
		var meta struct{ Author string }
		if yaml.Unmarshal([]byte(source), &meta) == nil {
			return strings.TrimSpace(meta.Author)
		}
	case "yara":
		set, err := parseYARA(source)
		if err != nil {
			return ""
		}
		var authors []string
		seen := map[string]bool{}
		for _, rule := range set.Rules {
			for _, m := range rule.Meta {
				author, _ := m.Value.(string)
				author = strings.TrimSpace(author)
				if strings.EqualFold(m.Key, "author") && author != "" && !seen[author] {
					authors = append(authors, author)
					seen[author] = true
				}
			}
		}
		return strings.Join(authors, ", ")
	}
	return ""
}

// Compile validates the rule before the caller starts reading the case.
func Compile(kind, source string) (matcher, error) {
	source = strings.TrimPrefix(source, "\ufeff")
	if len(source) > 64<<10 || !utf8.ValidString(source) || strings.TrimSpace(source) == "" || strings.ContainsRune(source, 0) {
		return nil, errors.New("se requiere una regla UTF-8 de hasta 64 KiB")
	}
	switch strings.ToLower(kind) {
	case "sigma":
		return compileSigma(source)
	case "yara":
		return compileYARA(source)
	default:
		return nil, fmt.Errorf("tipo de regla desconocido %q", kind)
	}
}
