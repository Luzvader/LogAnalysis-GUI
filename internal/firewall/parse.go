// Package firewall reads firewall exports without requiring the original appliance.
package firewall

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type Event struct {
	Raw    string
	Vendor string
	Fields map[string]string
	Line   int64
}

const maxSize = 16 << 20
const maxFields = 4096

// Parse emits one event at a time. Raw contains decoded text, without its final line ending.
// A callback error stops the import immediately.
func Parse(r io.Reader, emit func(Event) error) error {
	in := bufio.NewReaderSize(r, 64<<10)
	prefix, err := in.Peek(3)
	if err != nil && err != io.EOF {
		return err
	}
	switch {
	case bytes.HasPrefix(prefix, []byte{0xef, 0xbb, 0xbf}):
		in.Discard(3)
	case bytes.HasPrefix(prefix, []byte{0xff, 0xfe}), bytes.HasPrefix(prefix, []byte{0xfe, 0xff}):
		var order binary.ByteOrder = binary.LittleEndian
		if prefix[0] == 0xfe {
			order = binary.BigEndian
		}
		in.Discard(2)
		in = bufio.NewReaderSize(&utf16Reader{in, order}, 64<<10)
	}
	// A Check Point text export may also start with '['.
	prefix, err = in.Peek(8)
	if err != nil && err != io.EOF {
		return err
	}
	if len(prefix) > 0 {
		data, _ := in.Peek(in.Buffered())
		start := bytes.TrimSpace(data)
		if len(start) >= 2 && start[0] == '<' && (start[1] < '0' || start[1] > '9') {
			return parseXML(in, emit)
		}
		if len(start) > 0 && start[0] == '[' {
			rest := bytes.TrimSpace(start[1:])
			if len(rest) == 0 || rest[0] == '{' || rest[0] == ']' {
				return parseJSON(in, 1, emit)
			}
		}
		if len(start) > 0 && start[0] == '{' {
			return parseJSON(in, 1, emit)
		}
	}
	var table delimited
	var line int64
	first := true
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64<<10), maxSize+2)
	scanner.Split(physicalLine)
	for scanner.Scan() {
		line++
		n := line
		raw := scanner.Text()
		if first && !utf8.ValidString(raw) {
			return fmt.Errorf("línea %d: se requiere UTF-8 o UTF-16 con BOM", n)
		}
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if strings.HasPrefix(raw, "#Fields:") {
			table = delimited{' ', strings.Fields(raw[len("#Fields:"):])}
			if len(table.names) > maxFields {
				return fmt.Errorf("línea %d: demasiadas columnas", line)
			}
			first = false
			continue
		}
		if strings.HasPrefix(raw, "#") && (table.sep == ' ' || first && (strings.HasPrefix(raw, "#Software:") || strings.HasPrefix(raw, "#Version:") || strings.HasPrefix(raw, "#Time Format:"))) {
			continue
		}
		if first {
			table = header(trimEOL(raw))
			first = false
			if len(table.names) > maxFields {
				return fmt.Errorf("línea %d: demasiadas columnas", line)
			}
			if table.sep != 0 {
				continue
			}
		}
		if table.sep != 0 && table.sep != ' ' && strings.Count(raw, "\"")%2 != 0 {
			var b strings.Builder
			b.WriteString(raw)
			for {
				if !scanner.Scan() {
					if err := scanner.Err(); err != nil {
						return fmt.Errorf("línea %d: %w", line+1, err)
					}
					return fmt.Errorf("línea %d: comillas CSV sin cerrar", n)
				}
				line++
				if b.Len()+len(scanner.Bytes()) > maxSize+2 {
					return fmt.Errorf("línea %d: CSV supera 16 MiB", n)
				}
				b.Write(scanner.Bytes())
				if bytes.Count(scanner.Bytes(), []byte{'"'})%2 != 0 {
					break
				}
			}
			raw = b.String()
		}
		raw = trimEOL(raw)
		if len(raw) > maxSize || !utf8.ValidString(raw) {
			return fmt.Errorf("línea %d: supera 16 MiB o no es UTF-8/UTF-16 con BOM", n)
		}
		if table.sep == 0 && strings.HasPrefix(strings.TrimSpace(raw), "{") {
			if err := parseJSON(strings.NewReader(raw), n, emit); err != nil {
				return err
			}
			continue
		}
		capacity := len(table.names) + 10
		if table.sep == 0 {
			capacity += max(strings.Count(raw, "="), strings.Count(raw, ","))
		}
		e := Event{Raw: raw, Line: n, Fields: make(map[string]string, min(maxFields, capacity))}
		var err error
		if table.sep != 0 {
			err = table.read(&e)
		} else {
			err = message(&e)
		}
		if err != nil {
			return fmt.Errorf("línea %d: %w", n, err)
		}
		normalize(&e)
		if err := emit(e); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("línea %d: %w", line+1, err)
	}
	return nil
}

func physicalLine(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i+1], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}
func trimEOL(s string) string { return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r") }

// Reject malformed UTF-16 instead of silently replacing evidence characters.
type utf16Reader struct {
	r     *bufio.Reader
	order binary.ByteOrder
}

func (r *utf16Reader) unit() (rune, error) {
	b, err := r.r.Peek(2)
	if err != nil {
		if len(b) > 0 && err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	x := r.order.Uint16(b)
	r.r.Discard(2)
	return rune(x), nil
}
func (r *utf16Reader) Read(p []byte) (int, error) {
	n := 0
	for n+utf8.UTFMax <= len(p) {
		x, err := r.unit()
		if err != nil {
			return n, err
		}
		if utf16.IsSurrogate(x) {
			y, err := r.unit()
			if err != nil || utf16.DecodeRune(x, y) == utf8.RuneError {
				return n, errors.New("UTF-16 no válido")
			}
			x = utf16.DecodeRune(x, y)
		}
		n += utf8.EncodeRune(p[n:], x)
	}
	return n, nil
}
