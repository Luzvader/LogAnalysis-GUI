// Package rules matches local Sigma and YARA detections against one event at a time.
package rules

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

type matcher = func(raw string, fields map[string]string) (bool, error)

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
