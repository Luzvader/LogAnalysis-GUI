// Package workbook streams the tables of an XLSX archive as CSV.
package workbook

import (
	"archive/zip"
	"context"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
)

const (
	maxBytes   = 8 << 30
	maxRows    = 1 << 20
	maxColumns = 4096
)

type sheetInfo struct {
	Name string `xml:"name,attr"`
	ID   string `xml:"id,attr"`
}

type relationship struct {
	ID     string `xml:"Id,attr"`
	Target string `xml:"Target,attr"`
	Mode   string `xml:"TargetMode,attr"`
}

// Parse invokes sheet in workbook order. Each callback must consume its CSV
// before returning. The filename of a sheet is never used as a filesystem path.
func Parse(ctx context.Context, z *zip.Reader, sheet func(name string, r io.Reader) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(z.File) > 10000 {
		return errors.New("XLSX con demasiadas partes")
	}
	files := make(map[string]*zip.File)
	remaining := uint64(maxBytes)
	for _, f := range z.File {
		if f.UncompressedSize64 > remaining || files[f.Name] != nil {
			return errors.New("XLSX con partes duplicadas o más de 8 GiB descomprimidos")
		}
		remaining -= f.UncompressedSize64
		files[f.Name] = f
	}
	var book struct {
		XMLName xml.Name    `xml:"workbook"`
		Sheets  []sheetInfo `xml:"sheets>sheet"`
	}
	var rels struct {
		XMLName xml.Name       `xml:"Relationships"`
		Links   []relationship `xml:"Relationship"`
	}
	if err := metadata(files["xl/workbook.xml"], &book); err != nil {
		return err
	}
	if len(book.Sheets) == 0 || len(book.Sheets) > 128 {
		return errors.New("se requieren de 1 a 128 hojas en XLSX")
	}
	if err := metadata(files["xl/_rels/workbook.xml.rels"], &rels); err != nil {
		return err
	}
	links := make(map[string]string)
	for _, rel := range rels.Links {
		if rel.Mode != "" && rel.Mode != "Internal" {
			continue
		}
		if rel.ID == "" || links[rel.ID] != "" {
			return errors.New("identificador de relación XLSX vacío o duplicado")
		}
		target := "xl/" + rel.Target
		if strings.HasPrefix(rel.Target, "/") {
			target = rel.Target[1:]
		}
		links[rel.ID] = target
	}
	var shared []string
	if table := files["xl/sharedStrings.xml"]; table != nil {
		if table.UncompressedSize64 > 128<<20 {
			return errors.New("tabla de cadenas XLSX de más de 128 MiB")
		}
		err := streamXML(ctx, table, "sst", func(d *xmlStream, tok xml.Token) error {
			s, ok := tok.(xml.StartElement)
			if !ok || s.Name.Local != "si" {
				return nil
			}
			if len(shared) >= 1<<20 {
				return errors.New("demasiadas cadenas compartidas XLSX")
			}
			var text richText
			if err := d.read(&text, &s); err != nil {
				return err
			}
			shared = append(shared, text.value())
			return nil
		})
		if err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	out := csvBudget{remaining: maxBytes}
	for _, info := range book.Sheets {
		target := links[info.ID]
		if !fs.ValidPath(target) || !strings.HasPrefix(target, "xl/worksheets/") || files[target] == nil ||
			strings.TrimSpace(info.Name) == "" || len(info.Name) > 255 || seen[info.Name] {
			return fmt.Errorf("hoja XLSX inválida o no admitida %q", info.Name)
		}
		seen[info.Name] = true
		f := files[target]
		delete(files, target)
		if err := sendSheet(ctx, f, shared, &out, info.Name, sheet); err != nil {
			return fmt.Errorf("hoja %q: %w", info.Name, err)
		}
	}
	return nil
}

func metadata(f *zip.File, target any) error {
	if f == nil || f.UncompressedSize64 > 2<<20 {
		return errors.New("faltan metadatos XLSX o superan 2 MiB")
	}
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return xml.Unmarshal(data, target)
}

type xmlStream struct {
	*xml.Decoder
	depth int
}

func (d *xmlStream) read(target any, start *xml.StartElement) error {
	d.depth-- // DecodeElement consumes the end token as well.
	return d.DecodeElement(target, start)
}

func streamXML(ctx context.Context, f *zip.File, root string, visit func(*xmlStream, xml.Token) error) error {
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	limited := &io.LimitedReader{R: r}
	d := &xmlStream{Decoder: xml.NewDecoder(limited)}
	first := true
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Cap each token and decoded cell independently of the size of the sheet.
		limited.N = 1 << 20
		token, err := d.Token()
		if err == io.EOF && !first && limited.N > 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		switch t := token.(type) {
		case xml.StartElement:
			if d.depth == 0 && (!first || t.Name.Local != root) || d.depth >= 64 {
				return fmt.Errorf("%s: raíz o profundidad XML incorrecta", f.Name)
			}
			d.depth++
			first = false
		case xml.EndElement:
			d.depth--
		}
		if err := visit(d, token); err != nil {
			return err
		}
		if limited.N == 0 {
			return errors.New("elemento XLSX de más de 1 MiB")
		}
	}
}

// Repeated shared strings and sparse rows can expand beyond the XML input size.
type csvBudget struct {
	io.Writer
	remaining int64
}

func (w *csvBudget) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, errors.New("el CSV del libro supera 8 GiB")
	}
	w.remaining -= int64(len(p))
	return w.Writer.Write(p)
}

func sendSheet(ctx context.Context, f *zip.File, shared []string, out *csvBudget, name string, sheet func(string, io.Reader) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, writer := io.Pipe()
	out.Writer = writer
	done := make(chan error, 1)
	go func() {
		err := writeRows(ctx, f, shared, csv.NewWriter(out))
		writer.CloseWithError(err)
		done <- err
	}()
	defer reader.Close()
	err := sheet(name, reader)
	cancel()
	reader.Close()
	writeErr := <-done
	if err != nil {
		return err
	}
	return writeErr
}

type richText struct {
	Text string   `xml:"t"`
	Runs []string `xml:"r>t"`
}

func (text richText) value() string {
	return text.Text + strings.Join(text.Runs, "")
}

type cell struct {
	Ref     string   `xml:"r,attr"`
	Type    string   `xml:"t,attr"`
	Inline  richText `xml:"is"`
	Value   *string  `xml:"v"`
	Formula *string  `xml:"f"`
}

func (c cell) value(shared []string) (string, error) {
	if c.Formula != nil && (c.Value == nil || *c.Value == "" && c.Type != "str") {
		return "", errors.New("fórmula sin resultado guardado")
	}
	if c.Type == "inlineStr" {
		return c.Inline.value(), nil
	}
	if c.Value == nil {
		if c.Type == "s" {
			return "", errors.New("falta la referencia a cadena compartida")
		}
		return "", nil
	}
	if c.Type == "s" {
		idx, err := strconv.Atoi(*c.Value)
		if err != nil || idx < 0 || idx >= len(shared) {
			return "", errors.New("referencia a cadena XLSX inexistente")
		}
		return shared[idx], nil
	}
	return *c.Value, nil
}

func column(ref string, row int) (int, error) {
	col := 0
	for i, ch := range ref {
		if ch < 'A' || ch > 'Z' {
			if col > 0 && ref[i:] == strconv.Itoa(row) {
				return col - 1, nil
			}
			break
		}
		col = col*26 + int(ch-'A') + 1
		if col > maxColumns {
			break
		}
	}
	return 0, fmt.Errorf("celda XLSX inválida o fuera de rango %.32q", ref)
}

func writeRows(ctx context.Context, f *zip.File, shared []string, csvOut *csv.Writer) error {
	var row []string
	var number, size int
	var data, active bool
	err := streamXML(ctx, f, "worksheet", func(d *xmlStream, tok xml.Token) error {
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "sheetData":
				data = true
			case "row":
				if !data || active {
					return errors.New("fila XLSX fuera de la tabla")
				}
				active = true
				current := number + 1
				for _, a := range t.Attr {
					if a.Name.Local == "r" {
						current, _ = strconv.Atoi(a.Value)
					}
				}
				if current <= number || current > maxRows {
					return errors.New("fila XLSX fuera de orden o de rango")
				}
				for number++; number < current; number++ {
					if err := csvOut.Write(nil); err != nil {
						return err
					}
				}
				row, size = row[:0], 0
			case "c":
				if !active {
					return errors.New("celda XLSX fuera de la fila")
				}
				var c cell
				if err := d.read(&c, &t); err != nil {
					return err
				}
				col := len(row)
				if c.Ref != "" {
					var err error
					col, err = column(c.Ref, number)
					if err != nil {
						return err
					}
				}
				if col < len(row) || col >= maxColumns {
					return errors.New("columnas XLSX duplicadas o fuera de orden o de rango")
				}
				for len(row) < col {
					row = append(row, "")
				}
				value, err := c.value(shared)
				if err != nil {
					return fmt.Errorf("fila %d, columna %d: %w", number, col+1, err)
				}
				size += len(value)
				if size > 16<<20 {
					return errors.New("fila XLSX de más de 16 MiB")
				}
				row = append(row, value)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "sheetData":
				data = false
			case "row":
				active = false
				if size == 0 {
					return csvOut.Write(nil)
				}
				return csvOut.Write(row)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	csvOut.Flush()
	return csvOut.Error()
}
