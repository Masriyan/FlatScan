package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWebOutputConfig(t *testing.T) {
	dir := t.TempDir()
	inherited := Config{JSONPath: "-", ReportPath: "outside", IOCPath: "outside",
		HTMLPath: "outside", PDFPath: "outside", YARAPath: "outside", SigmaPath: "outside",
		STIXPath: "outside", ReportPackPath: "outside", BatchJSONPath: "outside",
		CaseID: "case", CaseDBPath: "outside", ExternalTools: true}
	for _, enabled := range []bool{false, true} {
		cfg := webScanConfig(inherited, &scanJob{OutDir: dir, Yara: enabled, Sigma: enabled, Stix: enabled, ReportPack: enabled})
		for _, path := range []string{cfg.JSONPath, cfg.ReportPath, cfg.IOCPath, cfg.HTMLPath, cfg.PDFPath} {
			if filepath.Dir(path) != dir {
				t.Fatalf("mandatory artifact is outside workspace: %q", path)
			}
		}
		for _, path := range []string{cfg.YARAPath, cfg.SigmaPath, cfg.STIXPath, cfg.ReportPackPath} {
			if (!enabled && path != "") || (enabled && filepath.Dir(path) != dir) {
				t.Fatalf("optional artifact (enabled %t): %q", enabled, path)
			}
		}
		if cfg.CaseID != "" || cfg.CaseDBPath != "" || cfg.BatchJSONPath != "" || cfg.ExternalTools {
			t.Fatalf("unexpected inherited destinations or external tool setting: %+v", cfg)
		}
	}
}

func TestWebExpiredJobReleasesSlot(t *testing.T) {
	job := &scanJob{ID: "expired", StartedAt: time.Now().Add(-webJobTimeout), OutDir: t.TempDir(), Queued: true}
	s := &webServer{jobs: map[string]*scanJob{job.ID: job}, pending: []*scanJob{job}, scanSlots: make(chan struct{}, 1),
		worker: func(ctx context.Context, _ Config, _ string) error { return ctx.Err() }}
	s.mu.Lock()
	s.dispatchScans()
	s.mu.Unlock()
	s.workers.Wait()
	if !job.Done || job.Err != "scan timed out" || len(s.scanSlots) != 0 {
		t.Fatalf("expired job: done=%t error=%q slots=%d", job.Done, job.Err, len(s.scanSlots))
	}
	if _, err := os.Stat(job.OutDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workspace after timeout: %v", err)
	}
}

func TestWebEvictionSkipsActiveWorkspaces(t *testing.T) {
	now := time.Now()
	s := &webServer{jobs: make(map[string]*scanJob), scanSlots: make(chan struct{}, 1)}
	for _, j := range []*scanJob{
		{ID: "active", OutDir: t.TempDir()},
		{ID: "download", OutDir: t.TempDir(), Done: true, FinishedAt: now.Add(-time.Hour), readers: 1},
		{ID: "idle", OutDir: t.TempDir(), Done: true, FinishedAt: now.Add(-time.Minute)},
	} {
		s.jobs[j.ID] = j
	}
	idle := s.jobs["idle"].OutDir
	if !s.evictJob(now) || s.evictJob(now) || len(s.jobs) != 2 {
		t.Fatalf("unexpected eviction: %v", s.jobs)
	}
	if _, err := os.Stat(idle); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("evicted workspace: %v", err)
	}
}

func TestWebArtifactBudget(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"first", "second"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("example"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkWebTree(dir, 14); err != nil {
		t.Fatal(err)
	}
	if err := checkWebTree(dir, 13); !errors.Is(err, errWebQuota) {
		t.Fatalf("artifact budget: %v", err)
	}
}
