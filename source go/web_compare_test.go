package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebCompareBenignScans(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	rules := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(rules, []byte(`{"name":"Fixture","rules":[{"id":"fixture-marker","name":"Fixture marker","strings_any":["garden fixture marker"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := &webServer{cfg: Config{PluginPaths: rules, NoProgress: true, NoSplash: true, MinStringLen: 4, MaxAnalyzeBytes: 1 << 20}, jobs: make(map[string]*scanJob), scanSlots: make(chan struct{}, 1)}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/result/", s.handleResult)
	mux.HandleFunc("GET /api/compare/{id}", s.handleCompare)
	request := func(method, path, contentType string, body io.Reader) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, body)
		r.Header.Set("Content-Type", contentType)
		mux.ServeHTTP(w, r)
		return w
	}
	upload := func(toggle, export string) resultResponse {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		file, err := form.CreateFormFile("file", "garden.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, "A garden fixture marker labels this ordinary sample.\n"); err != nil {
			t.Fatal(err)
		}
		for key, value := range map[string]string{"scan_rules": toggle, "mode": "quick", "yara": export} {
			if err := form.WriteField(key, value); err != nil {
				t.Fatal(err)
			}
		}
		if err := form.Close(); err != nil {
			t.Fatal(err)
		}
		w := request(http.MethodPost, "/api/scan", form.FormDataContentType(), &body)
		var accepted jobMetadata
		if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || w.Code != 202 || accepted.JobID == "" || accepted.Mode != "quick" {
			t.Fatalf("upload status=%d body=%s err=%v", w.Code, w.Body, err)
		}
		wantPolicy, wantState := "on", "pending"
		if toggle == "false" {
			wantPolicy, wantState = "off", "disabled"
		}
		if accepted.RulePackPolicy != wantPolicy || accepted.RuleStatus != wantState {
			t.Fatalf("upload metadata: %+v", accepted)
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			w = request(http.MethodGet, "/api/result/"+accepted.JobID, "", nil)
			if w.Code == 202 {
				continue
			}
			var result resultResponse
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != 200 || result.Status != "done" || result.Mode != "quick" || result.RulePackPolicy != wantPolicy || result.JobID != accepted.JobID {
				t.Fatalf("result status=%d body=%s err=%v", w.Code, w.Body, err)
			}
			return result
		}
		t.Fatal("scan did not finish")
		return resultResponse{}
	}
	off := upload("false", "true")
	if w := request(http.MethodGet, "/api/compare/"+off.JobID, "", nil); w.Code != 404 || !strings.Contains(w.Body.String(), "No comparable scan") {
		t.Fatalf("unpaired: %d %s", w.Code, w.Body)
	}
	on := upload("true", "false")
	if off.RuleStatus != "disabled" || on.RuleStatus != "loaded" || len(off.RuleMatches) != 0 || len(on.RuleMatches) != 1 || on.RuleMatches[0].RuleID != "fixture-marker" {
		t.Fatalf("rule state OFF=%s %+v ON=%s %+v", off.RuleStatus, off.RuleMatches, on.RuleStatus, on.RuleMatches)
	}
	for _, id := range []string{on.JobID, off.JobID} {
		w := request(http.MethodGet, "/api/compare/"+id, "", nil)
		var got comparisonResponse
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got.On.JobID != on.JobID || got.Off.JobID != off.JobID || got.SHA256 != on.Hashes.SHA256 || got.Mode != "quick" || got.RiskScoreDelta != on.RiskScore-off.RiskScore {
			t.Fatalf("compare status=%d body=%s err=%v", w.Code, w.Body, err)
		}
	}
	if err := os.Remove(rules); err != nil {
		t.Fatal(err)
	}
	unavailable := upload("true", "false")
	if unavailable.RuleStatus != "not_loaded" {
		t.Fatalf("missing rule pack reported %q", unavailable.RuleStatus)
	}
	if w := request(http.MethodGet, "/api/compare/"+unavailable.JobID, "", nil); w.Code != 404 || !strings.Contains(w.Body.String(), "did not load") {
		t.Fatalf("unloaded: %d %s", w.Code, w.Body)
	}
}

func TestWebCompareRejectsNonEquivalentJobs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*scanJob)
	}{
		{"different hash", func(j *scanJob) { j.Result.Hashes.SHA256 = strings.Repeat("b", 64) }},
		{"different mode", func(j *scanJob) { j.Mode = "deep" }},
		{"different filename", func(j *scanJob) { j.FileName = "garden.py" }},
		{"different carving", func(j *scanJob) { j.Analysis.Carve = true }},
		{"different analyze limit", func(j *scanJob) { j.Analysis.MaxAnalyzeBytes = 1 }},
		{"running", func(j *scanJob) { j.Done = false }},
		{"failed", func(j *scanJob) { j.Err = "failed" }},
		{"no result", func(j *scanJob) { j.Result = nil }},
		{"same policy", func(j *scanJob) { j.RulePaths = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newJob := func(id string) *scanJob {
				return &scanJob{ID: id, Mode: "quick", FileName: "garden.txt", Done: true, Result: &ScanResult{Hashes: Hashes{SHA256: strings.Repeat("a", 64)}}}
			}
			on, off := newJob("on"), newJob("off")
			on.RulePaths = "rules"
			on.Result.RulePacks = []RulePackSummary{{RulesLoaded: 1}}
			tc.mutate(on)
			s := &webServer{jobs: map[string]*scanJob{"on": on, "off": off}}
			for _, id := range []string{"on", "off", "unknown"} {
				if got, ok := s.compare(id); ok {
					t.Errorf("%s unexpectedly paired: %+v", id, got)
				}
			}
		})
	}
}
