package cases

import (
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Luzvader/LogAnalysis-GUI/internal/workbook"
	"github.com/bodgit/sevenzip"
	"github.com/nwaples/rardecode/v2"
)

const maxEntries = 10000

type archiveInput struct {
	context.Context
	*os.File
}

func (a archiveInput) ReadAt(p []byte, off int64) (int, error) {
	if err := a.Err(); err != nil {
		return 0, err
	}
	return a.File.ReadAt(p, off)
}

type memberInput struct {
	io.Reader
	err error
}

func (m *memberInput) Read(p []byte) (int, error) {
	n, err := m.Reader.Read(p)
	if err != nil && err != io.EOF {
		m.err = err
	}
	return n, err
}

func (ix *indexer) read(f *os.File, length int64, name string) error {
	a := archiveInput{ix.ctx, f}
	b := bufio.NewReader(io.NewSectionReader(a, 0, length))
	sig, err := b.Peek(8)
	if err != nil && err != io.EOF {
		return err
	}
	var format string
	switch {
	case strings.HasPrefix(string(sig), "\x1f\x8b"):
		format = "GZip"
		err = ix.readGzip(b)
	case strings.HasPrefix(string(sig), "PK\x03\x04") || strings.HasPrefix(string(sig), "PK\x05\x06"):
		format = "ZIP/XLSX"
		err = ix.readZip(a, length)
	case strings.HasPrefix(string(sig), "7z\xbc\xaf\x27\x1c"):
		format = "7z"
		err = ix.read7z(a, length)
	case strings.HasPrefix(string(sig), "Rar!\x1a\x07\x00") || string(sig) == "Rar!\x1a\x07\x01\x00":
		format = "RAR"
		err = ix.readRar(b)
	default:
		switch strings.ToLower(filepath.Ext(name)) {
		case ".zip", ".xlsx", ".7z", ".7zip", ".rar", ".gz", ".gzip":
			return errors.New("firma del archivo comprimido ausente o no compatible")
		}
		return ix.parse(b, "")
	}
	if err != nil {
		return fmt.Errorf("%s dañado o no compatible: %w", format, err)
	}
	return nil
}

func (ix *indexer) readGzip(r io.Reader) error {
	z, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer z.Close()
	remaining := int64(maxBytes)
	return ix.readMember(z, "", -1, &remaining)
}

var (
	errExpanded = errors.New("el tamaño expandido supera 256 GiB")
	errEntries  = errors.New("el archivo supera 10 000 entradas")
)

func (ix *indexer) readMember(r io.Reader, member string, size int64, remaining *int64) error {
	if len(member) > 8192 || strings.IndexByte(member, 0) >= 0 {
		return errors.New("nombre de entrada inválido")
	}
	if size > *remaining {
		return errExpanded
	}
	limit := &io.LimitedReader{R: checkedReader{ix.ctx, r}, N: *remaining + 1}
	input := &memberInput{Reader: limit}
	before := ix.count
	if err := ix.parse(input, member); err != nil {
		return fmt.Errorf("entrada %q: %w", member, err)
	}
	// Some parsers finish at a closing tag. Read to EOF to validate the entire stream.
	if _, err := io.Copy(io.Discard, input); input.err != nil || err != nil {
		return fmt.Errorf("entrada %q: %w", member, errors.Join(input.err, err))
	}
	if limit.N == 0 {
		return errExpanded
	}
	read := *remaining + 1 - limit.N
	if size >= 0 && read != size {
		return fmt.Errorf("tamaño incorrecto en la entrada %q", member)
	}
	*remaining -= read
	if member != "" && ix.count > before {
		ix.members++
	}
	return nil
}

func (ix *indexer) readZip(r io.ReaderAt, length int64) error {
	z, err := zip.NewReader(r, length)
	if err != nil {
		return err
	}
	if len(z.File) > maxEntries {
		return errEntries
	}
	declared := uint64(maxBytes)
	var xlsx bool
	for _, entry := range z.File {
		if entry.UncompressedSize64 > declared {
			return errExpanded
		}
		declared -= entry.UncompressedSize64
		xlsx = xlsx || entry.Name == "xl/workbook.xml"
	}
	if xlsx {
		return workbook.Parse(ix.ctx, z, func(sheet string, r io.Reader) error { return ix.parse(r, sheet) })
	}
	remaining := int64(maxBytes)
	for _, entry := range z.File {
		info := entry.FileInfo()
		if info.IsDir() {
			continue
		}
		if entry.Name == "" {
			return errors.New("ruta interna ausente")
		}
		if entry.Name == "manifest.json" {
			return errors.New("usa Importar caso para los paquetes de casos")
		}
		r, err := entry.Open()
		if err != nil {
			return fmt.Errorf("entrada %q: %w", entry.Name, err)
		}
		err = errors.Join(ix.readMember(r, entry.Name, int64(entry.UncompressedSize64), &remaining), r.Close())
		if err != nil {
			return err
		}
	}
	return nil
}

func (ix *indexer) read7z(r io.ReaderAt, length int64) error {
	z, err := sevenzip.NewReader(r, length)
	if err != nil {
		return err
	}
	if len(z.File) > maxEntries {
		return errEntries
	}
	declared := uint64(maxBytes)
	for _, entry := range z.File {
		if entry.UncompressedSize > declared {
			return errExpanded
		}
		declared -= entry.UncompressedSize
	}
	remaining := int64(maxBytes)
	for _, entry := range z.File {
		info := entry.FileInfo()
		if info.IsDir() {
			continue
		}
		if entry.Name == "" {
			return errors.New("ruta interna ausente")
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("tipo de entrada no compatible: %q", entry.Name)
		}
		r, err := entry.Open()
		if err != nil {
			return fmt.Errorf("entrada %q: %w", entry.Name, err)
		}
		sum := crc32.NewIEEE()
		err = ix.readMember(io.TeeReader(r, sum), entry.Name, int64(entry.UncompressedSize), &remaining)
		// Close before opening the next member so 7-Zip can reuse the solid decoder.
		if err = errors.Join(err, r.Close()); err != nil {
			return err
		}
		if entry.CRC32 != 0 && entry.CRC32 != sum.Sum32() {
			return fmt.Errorf("CRC incorrecto en la entrada %q", entry.Name)
		}
	}
	return nil
}

func (ix *indexer) readRar(r io.Reader) error {
	z, err := rardecode.NewReader(r, rardecode.MaxDictionarySize(256<<20))
	if err != nil {
		return err
	}
	remaining := int64(maxBytes)
	for count := 0; ; count++ {
		entry, err := z.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if count == maxEntries {
			return errEntries
		}
		if entry.Encrypted || entry.HeaderEncrypted {
			return errors.New("no se admiten archivos protegidos con contraseña")
		}
		if entry.LinkType != rardecode.LinkTypeNone {
			return fmt.Errorf("tipo de entrada no compatible: %q", entry.Name)
		}
		if entry.IsDir {
			continue
		}
		if entry.Name == "" {
			return errors.New("ruta interna ausente")
		}
		if !entry.Mode().IsRegular() {
			return fmt.Errorf("tipo de entrada no compatible: %q", entry.Name)
		}
		size := entry.UnPackedSize
		if entry.UnKnownSize {
			size = -1
		}
		if err := ix.readMember(z, entry.Name, size, &remaining); err != nil {
			return err
		}
	}
}
