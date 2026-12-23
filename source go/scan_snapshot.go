package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Limits total input I/O and snapshot disk use independently of the prefix retained for analysis.
const maxScanInputBytes int64 = 1 << 30

type scanSnapshot struct {
	*os.File
	dir    string
	size   int64
	data   []byte
	hashes Hashes
}

func (s *scanSnapshot) close() {
	_ = s.Close()
	_ = os.RemoveAll(s.dir)
}

func captureScanSnapshot(path string, maxInput, maxAnalysis int64, progress *Progress) (*scanSnapshot, error) {
	// Avoid opening known special files, then validate the actual opened handle.
	before, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	source, err := openScanInput(path)
	if err != nil {
		return nil, err
	}
	defer source.Close() //nolint:errcheck // read-only handle: Close discards nothing
	stat, err := source.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || !os.SameFile(before, stat) {
		return nil, fmt.Errorf("input changed before capture: %s", path)
	}
	if stat.Size() > maxInput {
		return nil, fmt.Errorf("input exceeds %d-byte scan limit", maxInput)
	}
	dir, err := os.MkdirTemp("", "flatscan-snapshot-*")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	snapshotPath := filepath.Join(dir, "sample"+filepath.Ext(filepath.Base(path)))
	dest, err := os.OpenFile(snapshotPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	s := &scanSnapshot{dir: dir}
	s.size, s.data, s.hashes, err = copyScanSnapshot(dest, source, maxInput, maxAnalysis)
	closeErr := dest.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	after, err := source.Stat()
	if err != nil {
		return nil, err
	}
	if after.Size() != s.size || stat.Size() != s.size || !after.ModTime().Equal(stat.ModTime()) {
		return nil, fmt.Errorf("input changed during capture: %s", path)
	}
	if err := os.Chmod(snapshotPath, 0400); err != nil {
		return nil, err
	}
	s.File, err = os.Open(snapshotPath)
	if err != nil {
		return nil, err
	}
	ok = true
	progress.Set(16, "snapshot captured and hashed")
	return s, nil
}

func copyScanSnapshot(dest io.Writer, source io.Reader, maxInput, maxAnalysis int64) (int64, []byte, Hashes, error) {
	md5h, sha1h, sha256h, sha512h := md5.New(), sha1.New(), sha256.New(), sha512.New()
	writer := io.MultiWriter(dest, md5h, sha1h, sha256h, sha512h)
	var prefix bytes.Buffer
	var total int64
	buf := make([]byte, defaultReadBufSize)
	limited := io.LimitReader(source, maxInput+1)
	for {
		n, err := limited.Read(buf)
		total += int64(n)
		if total > maxInput {
			return 0, nil, Hashes{}, fmt.Errorf("input exceeds %d-byte scan limit", maxInput)
		}
		if _, writeErr := writer.Write(buf[:n]); writeErr != nil {
			return 0, nil, Hashes{}, writeErr
		}
		if retained := minInt64(int64(n), maxAnalysis-int64(prefix.Len())); retained > 0 {
			prefix.Write(buf[:retained])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, nil, Hashes{}, err
		}
	}
	return total, prefix.Bytes(), Hashes{MD5: hex.EncodeToString(md5h.Sum(nil)), SHA1: hex.EncodeToString(sha1h.Sum(nil)), SHA256: hex.EncodeToString(sha256h.Sum(nil)), SHA512: hex.EncodeToString(sha512h.Sum(nil))}, nil
}
