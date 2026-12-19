package workbook

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

const (
	book = `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>
		<sheet sheetId="1" name="FW 1" r:id="rId3"/>
		<sheet sheetId="2" name="FW 2" state="hidden" r:id="rId2"/>
	</sheets></workbook>`
	rels = `<Relationships>
		<Relationship Id="rId2" Target="/xl/worksheets/sheet1.xml" />
		<Relationship Id="rId3" Target="worksheets/sheet2.xml" />
	</Relationships>`
	sst   = `<sst><si><t>source</t></si><si><r><t>ac</t></r><r><t>tion</t></r></si></sst>`
	table = `<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>
		<row r="3"><c r="A3" t="inlineStr"><is><t>192.0.2.1</t></is></c>
		<c r="B3"><f>42+1</f><v>43</v></c><c t="str"><v>deny,"log"</v></c></row>`
)

func sample(t *testing.T, links, contents string) *zip.Reader {
	t.Helper()
	var b bytes.Buffer
	writer := zip.NewWriter(&b)
	for name, text := range map[string]string{
		"xl/workbook.xml":            book,
		"xl/_rels/workbook.xml.rels": links,
		"xl/sharedStrings.xml":       sst,
		"xl/worksheets/sheet2.xml":   "<worksheet><sheetData>" + contents + "</sheetData></worksheet>",
		"xl/worksheets/sheet1.xml":   `<worksheet><sheetData><row><c t="inlineStr"><is><r><t>E&amp;</t></r><r><t>W</t></r></is></c><c t="b"><v>1</v></c></row></sheetData></worksheet>`,
	} {
		f, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return reader
}

func TestTables(t *testing.T) {
	var out strings.Builder
	err := Parse(t.Context(), sample(t, rels, table), func(name string, r io.Reader) error {
		out.WriteString(name + "\n")
		_, err := io.Copy(&out, r)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "FW 1\nsource,,action\n\n192.0.2.1,43,\"deny,\"\"log\"\"\"\nFW 2\nE&W,1\n"
	if got := out.String(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func consume(_ string, r io.Reader) error {
	_, err := io.Copy(io.Discard, r)
	return err
}

func TestInvalidTables(t *testing.T) {
	for name, row := range map[string]string{
		"outside":      "<c/>",
		"missing":      `<row><c t="s"/></row>`,
		"emptyFormula": `<row><c><f>42+1</f><v/></c></row>`,
		"deep":         strings.Repeat("<extra>", 70) + strings.Repeat("</extra>", 70),
		"unknown":      `<row><c t="s"><v>3</v></c></row>`,
		"overflow":     `<row><c r="XFD1"/></row>`,
		"duplicate":    `<row><c r="B1"/><c r="B1"/></row>`,
		"wrongRow":     `<row><c r="A2"/></row>`,
		"unordered":    `<row r="7"/><row r="6"/>`,
		"formula":      `<row><c><f>42+1</f></c></row>`,
		"broken":       `<row>`,
		"long":         `<row><c><v>` + strings.Repeat("x", 2<<20) + `</v></c></row>`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := Parse(t.Context(), sample(t, rels, row), consume); err == nil {
				t.Fatal("invalid sheet accepted")
			}
		})
	}
}

func TestInvalidArchive(t *testing.T) {
	for _, invalid := range []string{
		strings.ReplaceAll(rels, "Target=", "TargetMode=\"External\" Target="),
		strings.ReplaceAll(rels, "worksheets/", "worksheets/../"),
		strings.ReplaceAll(rels, "rId2", "rId3"),
	} {
		if err := Parse(t.Context(), sample(t, invalid, table), consume); err == nil {
			t.Fatalf("invalid relationships accepted: %s", invalid)
		}
	}
	z := sample(t, rels, table)
	z.File[0].UncompressedSize64 = maxBytes + 1
	if err := Parse(t.Context(), z, consume); err == nil {
		t.Fatal("oversized workbook accepted")
	}
}

func TestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Parse(ctx, sample(t, rels, table), consume); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want cancellation", err)
	}
	stop := errors.New("stop")
	large := sample(t, rels, strings.Repeat("<row><c><v>123456</v></c></row>", 10000))
	err := Parse(t.Context(), large, func(_ string, r io.Reader) error {
		if _, err := io.ReadFull(r, make([]byte, 16)); err != nil {
			t.Fatal(err)
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("got %v, want callback error", err)
	}
}
