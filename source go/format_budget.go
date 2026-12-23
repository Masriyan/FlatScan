package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var errZIPMetadataBudget = errors.New("ZIP metadata byte budget exhausted")
var errZIPCompressedBudget = errors.New("ZIP compressed input byte budget exhausted")
var errZIPOutputBudget = errors.New("ZIP decompression byte budget exhausted")

type formatBudget struct {
	metadata, compressed, decompressed, decode int64
	dexStrings                                 int
}

func newFormatBudget() *formatBudget {
	return &formatBudget{metadata: 4 << 20, compressed: 128 << 20, decompressed: 128 << 20, decode: 16 << 20, dexStrings: 100000}
}

func addFormatCoverage(result *ScanResult, reason string) {
	AddFinding(result, "Info", "Coverage", "Format analysis incomplete", reason, 0, 0)
}

type zipBudgetReader struct {
	io.ReaderAt
	remaining  *int64
	limitError error
	exhausted  bool
}

func (r *zipBudgetReader) ReadAt(p []byte, off int64) (int, error) {
	if int64(len(p)) > *r.remaining {
		r.exhausted = true
		return 0, r.limitError
	}
	*r.remaining -= int64(len(p))
	return r.ReaderAt.ReadAt(p, off)
}

func openBoundedZIP(input io.ReaderAt, size int64, budget *formatBudget) ([]*zip.File, error) {
	reader := &zipBudgetReader{ReaderAt: input, remaining: &budget.metadata, limitError: errZIPMetadataBudget}
	// The standard reader can preallocate from the EOCD entry count before
	// reading entries. Reject ZIP64 directory metadata (whose count can exceed
	// the classic 16-bit bound), then meter the actual metadata reads independently.
	tail := make([]byte, minInt64(size, 65*1024))
	if _, err := reader.ReadAt(tail, size-int64(len(tail))); err != nil {
		return nil, err
	}
	end := zipDirectoryEnd(tail[len(tail)-min(len(tail), 1024):])
	if end >= 0 {
		end += len(tail) - min(len(tail), 1024)
	} else {
		end = zipDirectoryEnd(tail)
	}
	if end < 0 {
		return nil, zip.ErrFormat
	}
	if binary.LittleEndian.Uint16(tail[end+10:]) == 0xffff ||
		binary.LittleEndian.Uint32(tail[end+12:]) == 0xffffffff ||
		binary.LittleEndian.Uint32(tail[end+16:]) == 0xffffffff {
		return nil, errors.New("ZIP64 directory metadata not inspected")
	}

	archive, err := zip.NewReader(reader, size)
	if reader.exhausted {
		return nil, errZIPMetadataBudget
	}
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, err
	}
	reader.remaining = &budget.compressed
	reader.limitError = errZIPCompressedBudget
	return archive.File, nil
}

// Match archive/zip's classic EOCD search before invoking its parser.
func zipDirectoryEnd(tail []byte) int {
	for end := len(tail) - 22; end >= 0; end-- {
		if !bytes.Equal(tail[end:end+4], []byte("PK\x05\x06")) {
			continue
		}
		if int(binary.LittleEndian.Uint16(tail[end+20:])) > len(tail)-end-22 {
			return -1
		}
		return end
	}
	return -1
}

func (b *formatBudget) chargeDecode(data []byte) bool {
	if int64(len(data)) > b.decode {
		return false
	}
	b.decode -= int64(len(data))
	return true
}

func (b *formatBudget) readEntry(file *zip.File, maxBytes int64) ([]byte, error) {
	if file.UncompressedSize64 > uint64(maxBytes) { //nolint:gosec // G115: callers pass a positive limit
		return nil, fmt.Errorf("ZIP per-entry byte limit reached")
	}
	if b.decompressed <= 0 || file.UncompressedSize64 >= uint64(b.decompressed) {
		return nil, errZIPOutputBudget
	}
	handle, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer handle.Close() //nolint:errcheck // read-only handle: Close discards nothing
	limit := minInt64(maxBytes+1, b.decompressed)
	// Charge reads even on failure. archive/zip may return a checksum or size
	// error without returning the bytes already produced by the decompressor.
	reserve := minInt64(limit, int64(file.UncompressedSize64)+32*1024) //nolint:gosec // G115: the size is at most maxBytes, checked above
	data, err := io.ReadAll(io.LimitReader(handle, reserve))
	if err != nil {
		b.decompressed -= reserve
		return nil, err
	}
	b.decompressed -= int64(len(data))
	if int64(len(data)) == reserve || uint64(len(data)) != file.UncompressedSize64 {
		return nil, errors.New("ZIP entry size check incomplete")
	}
	return data, nil
}
