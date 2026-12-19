package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Both decoders may read ahead. Keep only the current record plus that read-ahead.
type frames struct {
	raw  bytes.Buffer
	src  io.LimitedReader
	base int64
}

func (f *frames) reader(in io.Reader) io.Reader {
	f.src = io.LimitedReader{R: in, N: maxSize + 1}
	return io.TeeReader(&f.src, &f.raw)
}
func (f *frames) take(end int64) []byte {
	b := f.raw.Next(int(end - f.base))
	f.base = end
	f.src.N = maxSize + 1 - int64(f.raw.Len())
	return b
}

type jsonStream struct {
	frames
	d    *json.Decoder
	line int64
	emit func(Event) error
}

func parseJSON(in io.Reader, line int64, emit func(Event) error) error {
	p := jsonStream{line: line, emit: emit}
	p.d = json.NewDecoder(p.reader(in))
	p.d.UseNumber()
	for {
		token, err := p.d.Token()
		if err == io.EOF && p.src.N != 0 {
			return nil
		}
		if err == nil {
			if token == json.Delim('[') {
				err = p.array()
			} else {
				err = p.event(token, true)
			}
		}
		if err != nil {
			if p.src.N == 0 {
				return fmt.Errorf("línea %d: JSON supera 16 MiB", p.line)
			}
			return fmt.Errorf("línea %d: %w", p.line, err)
		}
	}
}
func (p *jsonStream) consume() []byte {
	b := p.take(p.d.InputOffset())
	p.line += int64(bytes.Count(b, []byte{'\n'}))
	return b
}

// Handles both top-level arrays and common API envelopes without loading all rows.
func (p *jsonStream) array() error {
	p.consume()
	for p.d.More() {
		token, err := p.d.Token()
		if err != nil {
			return err
		}
		if err = p.event(token, false); err != nil {
			return err
		}
	}
	_, err := p.d.Token()
	p.consume()
	return err
}
func (p *jsonStream) event(start json.Token, top bool) error {
	if start != json.Delim('{') {
		return errors.New("se esperaba un objeto JSON")
	}
	e := Event{Fields: make(map[string]string)}
	d := p.d
	envelope := false
	// Token traversal retains duplicate keys and avoids rounding long IDs.
	var walk func(string, int, json.Token) error
	walk = func(key string, depth int, t json.Token) error {
		if depth > 64 || len(key) > 4096 {
			return errors.New("JSON demasiado anidado")
		}
		if t != json.Delim('[') && t != json.Delim('{') {
			if t == nil {
				t = "null"
			}
			return add(e.Fields, key, fmt.Sprint(t))
		}
		if top && depth == 1 && t == json.Delim('[') && (key == "logs" || key == "events" || key == "records") {
			envelope = true
			return p.array()
		}
		for i := 0; d.More(); i++ {
			var sub string
			if t == json.Delim('{') {
				name, err := d.Token()
				if err != nil {
					return err
				}
				sub = name.(string)
				if depth != 0 {
					sub = key + "." + sub
				}
			} else {
				sub = fmt.Sprintf("%s[%d]", key, i)
			}
			value, err := d.Token()
			if err != nil {
				return err
			}
			if err = walk(sub, depth+1, value); err != nil {
				return err
			}
		}
		_, err := d.Token()
		return err
	}
	if err := walk("", 0, start); err != nil {
		return err
	}
	b := p.consume()
	if envelope {
		return nil
	}
	i := bytes.IndexByte(b, '{')
	if i < 0 || len(b)-i > maxSize || !utf8.Valid(b) {
		return errors.New("JSON no válido")
	}
	e.Raw = string(b[i:])
	e.Line = p.line - int64(bytes.Count(b[i:], []byte{'\n'}))
	normalize(&e)
	return p.emit(e)
}
