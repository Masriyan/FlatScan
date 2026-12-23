package main

import (
	"fmt"
	"os"
	"time"
)

// Each admitted upload reserves a job entry before multipart spill or workspace
// allocation. A full registry evicts the oldest idle completed job first.
func (s *webServer) reserveUpload() bool {
	for {
		s.mu.Lock()
		if s.closed || s.uploads >= maxWebUploads ||
			s.uploads+len(s.pending)+len(s.scanSlots) >= maxWebQueuedScans+cap(s.scanSlots) {
			s.mu.Unlock()
			return false
		}
		if s.uploads+len(s.jobs) < maxWebJobs {
			s.uploads++
			s.mu.Unlock()
			return true
		}
		s.mu.Unlock()
		if !s.evictJob(time.Now()) {
			return false
		}
	}
}

func (s *webServer) evictJob(before time.Time) bool {
	s.mu.Lock()
	var oldest *scanJob
	for _, job := range s.jobs {
		if !job.Done || job.removing || job.readers != 0 || job.FinishedAt.After(before) {
			continue
		}
		if oldest == nil || job.FinishedAt.Before(oldest.FinishedAt) {
			oldest = job
		}
	}
	if oldest == nil {
		s.mu.Unlock()
		return false
	}
	oldest.removing = true
	s.mu.Unlock()

	err := removeWebWorkspace(oldest.OutDir)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		// Keep charging the job for space we could not reclaim. Retry later.
		oldest.removing = false
		oldest.Result, oldest.Outputs = nil, nil
		oldest.Err = "workspace cleanup failed"
		return false
	}
	delete(s.jobs, oldest.ID)
	return true
}

func removeWebWorkspace(dir string) error {
	err := os.RemoveAll(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[flatscan-web] WARNING: could not remove workspace %s: %v\n", dir, err)
	}
	return err
}

func (s *webServer) reserveResponse() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.responses >= maxWebResponses {
		return false
	}
	s.responses++
	return true
}

func (s *webServer) releaseResponse() {
	s.mu.Lock()
	s.responses--
	s.mu.Unlock()
}

func webDownloadName(name, format string) string {
	switch format {
	case "iocs":
		return name + ".iocs.txt"
	case "stix":
		return name + ".stix.json"
	case "pack":
		return name + ".pack.zip"
	default:
		return name + "." + format
	}
}
