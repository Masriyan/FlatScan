package main

// TEMPORARY QA harness (pre-Black Hat Arsenal). Not for commit.

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func qaSeedZip(entries map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, _ := zw.Create(name)
		_, _ = w.Write(body)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func qaScanAndRender(t *testing.T, data []byte) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fuzz.bin")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseFlags([]string{"-m", "deep", "--carve", "-f", path})
	if err != nil {
		t.Fatal(err)
	}
	cfg.NoProgress, cfg.NoSplash, cfg.Quiet, cfg.NoColor = true, true, true, true
	result, err := ScanFile(cfg, NewProgress(false, io.Discard))
	if err != nil {
		return
	}
	if result.RiskScore < 0 || result.RiskScore > 100 {
		t.Fatalf("risk score out of range: %d", result.RiskScore)
	}
	for _, m := range []string{"Full", "summary", "minimal"} {
		_ = RenderReport(result, m)
		_ = RenderColorReport(result, m)
	}
	_ = RenderHTMLReport(result)
	_ = RenderYARARule(result)
	_ = RenderSigmaRule(result)
	_ = RenderExecutiveMarkdown(result)
	out := filepath.Join(dir, "out")
	if err := WriteReportPack(out, result, cfg); err != nil {
		t.Fatalf("report pack: %v", err)
	}
}

func FuzzQAScanPipeline(f *testing.F) {
	for _, s := range []string{"sample/sample1", "sample/sample2", "sample/sample3", "sample/sample4.exe"} {
		b, err := os.ReadFile(s)
		if err != nil {
			continue
		}
		f.Add(b[:min(len(b), 48<<10)])
		f.Add(b[len(b)-min(len(b), 16<<10):])
	}
	f.Add([]byte{})
	f.Add([]byte("MZ"))
	f.Add([]byte("\x7fELF\x02\x01\x01"))
	f.Add([]byte("%PDF-1.7\n1 0 obj<</OpenAction<</S/JavaScript/JS(app.alert(1))>>>>endobj\n%%EOF"))
	f.Add([]byte("L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"))
	f.Add([]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"))
	f.Add([]byte("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA= http://1.2.3.4/a.exe"))
	f.Add(qaSeedZip(map[string][]byte{"AndroidManifest.xml": []byte("\x03\x00\x08\x00"), "classes.dex": []byte("dex\n035\x00")}))
	f.Add(qaSeedZip(map[string][]byte{"a.zip": qaSeedZip(map[string][]byte{"b.exe": []byte("MZ\x90\x00PE\x00\x00")})}))
	f.Fuzz(func(t *testing.T, data []byte) {
		qaScanAndRender(t, data)
	})
}

func TestQATimeCorpus(t *testing.T) {
	dir := os.Getenv("QA_CORPUS")
	if dir == "" {
		t.Skip()
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		raw, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		data := qaDecodeCorpus(t, raw)
		start := time.Now()
		qaScanAndRender(t, data)
		t.Logf("QATIME %8.2fs size=%7d head=%q %s", time.Since(start).Seconds(), len(data), data[:min(len(data), 12)], e.Name())
	}
}

func qaDecodeCorpus(t *testing.T, raw []byte) []byte {
	lines := strings.SplitN(string(raw), "\n", 3)
	v := strings.TrimSpace(lines[1])
	v = strings.TrimSuffix(strings.TrimPrefix(v, "[]byte("), ")")
	s, err := strconv.Unquote(v)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return []byte(s)
}

func TestQAProfileFile(t *testing.T) {
	path := os.Getenv("QA_FILE")
	if path == "" {
		t.Skip()
	}
	cfg, err := parseFlags([]string{"-m", "deep", "--carve", "-f", path})
	if err != nil {
		t.Fatal(err)
	}
	cfg.NoProgress, cfg.NoSplash, cfg.Quiet, cfg.NoColor = true, true, true, true
	start := time.Now()
	if _, err := ScanFile(cfg, NewProgress(false, io.Discard)); err != nil {
		t.Fatal(err)
	}
	t.Logf("QATIME %.2fs", time.Since(start).Seconds())
}
