package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

type webQueueUnreadBody struct{ read bool }

func (b *webQueueUnreadBody) Read([]byte) (int, error) {
	b.read = true
	return 0, errors.New("unexpected body read")
}

func TestWebQueueAdmission(t *testing.T) {
	dir := t.TempDir()
	setTempDir(t, dir)
	s := &webServer{cfg: Config{NoProgress: true, NoSplash: true, MinStringLen: 4, MaxAnalyzeBytes: 1 << 20}, jobs: make(map[string]*scanJob), scanSlots: make(chan struct{}, 1)}
	s.scanSlots <- struct{}{} // hold the only slot until the queue is full

	upload := func() string {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		file, err := form.CreateFormFile("file", "garden.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, "An ordinary garden note.\n"); err != nil {
			t.Fatal(err)
		}
		if err := form.WriteField("mode", "quick"); err != nil {
			t.Fatal(err)
		}
		if err := form.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/scan", &body)
		req.Header.Set("Content-Type", form.FormDataContentType())
		w := httptest.NewRecorder()
		s.handleScan(w, req)
		var job jobMetadata
		if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil || w.Code != 202 || job.JobID == "" {
			t.Fatalf("upload status=%d body=%s decode=%v", w.Code, w.Body, err)
		}
		return job.JobID
	}
	poll := func(id string) (int, resultResponse) {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleResult(w, httptest.NewRequest(http.MethodGet, "/api/result/"+id, nil))
		var got resultResponse
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return w.Code, got
	}

	// Invalid input must not consume an upload reservation.
	for range maxWebUploads + 1 {
		w := httptest.NewRecorder()
		s.handleScan(w, httptest.NewRequest(http.MethodPost, "/api/scan", nil))
		if w.Code != 400 {
			t.Fatalf("invalid upload: %d %s", w.Code, w.Body)
		}
	}
	var ids []string
	for range maxWebQueuedScans {
		id := upload()
		ids = append(ids, id)
		if code, got := poll(id); code != 202 || got.Status != "queued" {
			t.Fatalf("queued poll: %d %q", code, got.Status)
		}
	}
	assertBusy := func() {
		t.Helper()
		body := &webQueueUnreadBody{}
		req := httptest.NewRequest(http.MethodPost, "/api/scan", body)
		w := httptest.NewRecorder()
		s.handleScan(w, req)
		if w.Code != 503 || w.Header().Get("Retry-After") != "2" || body.read {
			t.Fatalf("busy: status=%d headers=%v body read=%v", w.Code, w.Header(), body.read)
		}
	}
	assertBusy()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(ids) {
		t.Fatalf("temp entries=%v err=%v", entries, err)
	}

	s.mu.Lock()
	<-s.scanSlots
	s.dispatchScans()
	fifo := !s.jobs[ids[0]].Queued && s.jobs[ids[1]].Queued
	s.mu.Unlock()
	if !fifo {
		t.Error("dispatcher did not start oldest queued job first")
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, id := range ids {
		for {
			code, got := poll(id)
			if code == 200 && got.Status == "done" {
				break
			}
			if code != 202 || time.Now().After(deadline) {
				t.Fatalf("draining queue: %d %q", code, got.Status)
			}
			time.Sleep(time.Millisecond)
		}
	}
	s.mu.Lock()
	s.uploads = maxWebUploads // emulate concurrent admitted uploads
	s.mu.Unlock()
	assertBusy()
}

// setTempDir redirects os.TempDir. Windows reads TMP and TEMP, not TMPDIR.
func setTempDir(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, dir)
	}
}
