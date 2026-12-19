package firewall

import (
	"bufio"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Keep only the active entry and the decoder's read-ahead, preserving original markup.
func parseXML(in *bufio.Reader, emit func(Event) error) error {
	var f frames
	d := xml.NewDecoder(f.reader(in))
	d.CharsetReader = func(name string, r io.Reader) (io.Reader, error) {
		switch strings.ToLower(name) {
		case "utf-16", "utf-16le", "utf-16be":
			return r, nil // BOM was handled by Parse.
		}
		return nil, fmt.Errorf("codificación XML desconocida: %s", name)
	}
	var e Event
	var value strings.Builder
	var tags []string
	count := 0
	depth := 0
	for {
		line, _ := d.InputPos()
		t, err := d.Token()
		if f.src.N == 0 && err != nil {
			return fmt.Errorf("línea %d: XML supera 16 MiB", line)
		}
		if err == io.EOF {
			if count == 0 {
				return errors.New("XML sin eventos entry, row, event o record")
			}
			return nil
		}
		if err != nil {
			return err
		}
		size := d.InputOffset() - f.base
		if size > maxSize {
			return fmt.Errorf("línea %d: XML supera 16 MiB", line)
		}
		switch el := t.(type) {
		case xml.StartElement:
			depth++
			if depth > 64 {
				return errors.New("XML demasiado anidado")
			}
			tag := el.Name.Local
			if len(tags) == 0 {
				switch strings.ToLower(tag) {
				case "entry", "row", "event", "record", "logentry", "logrecord":
					e = Event{Line: int64(line), Fields: make(map[string]string)}
				}
			}
			if e.Fields != nil {
				for _, a := range el.Attr {
					if strings.EqualFold(a.Name.Local, "name") && (tag == "field" || tag == "Data") {
						tag = a.Value
						continue
					}
					key := a.Name.Local
					if len(tags) > 0 {
						key = tag + "." + key
					}
					if err = add(e.Fields, key, a.Value); err != nil {
						return err
					}
				}
				tags = append(tags, tag)
				value.Reset()
			}
		case xml.CharData:
			if len(tags) != 0 {
				value.Write(el)
			}
		case xml.EndElement:
			depth--
			if len(tags) != 0 {
				if s := strings.TrimSpace(value.String()); s != "" {
					if err = add(e.Fields, tags[len(tags)-1], s); err != nil {
						return err
					}
				}
				value.Reset()
				tags = tags[:len(tags)-1]
				if len(tags) == 0 {
					e.Raw = string(f.raw.Bytes()[:size])
					normalize(&e)
					if err = emit(e); err != nil {
						return err
					}
					count++
					e = Event{}
				}
			}
		}
		if e.Fields == nil {
			f.take(d.InputOffset())
		}
	}
}
