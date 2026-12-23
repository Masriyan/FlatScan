package main

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxUploadBytes    = 256 << 20
	multipartMemory   = 1 << 20
	maxWebUploads     = 2
	maxWebQueuedScans = 4
	maxWebScans       = 2
	maxWebJobs        = 12
	maxWebResponses   = 4
	maxWebDownloads   = 2
	maxWebArtifacts   = 64 << 20
	maxWebResult      = 8 << 20
	webJobTimeout     = 5 * time.Minute
)

// downloadOrder defines the deterministic ordering used when reporting
// available_downloads to the client.
var downloadOrder = []string{"json", "txt", "html", "pdf", "iocs", "yar", "yml", "stix", "pack"}

// downloadContentType maps a download format to its HTTP Content-Type.
var downloadContentType = map[string]string{
	"json": "application/json",
	"txt":  "text/plain; charset=utf-8",
	"html": "text/html; charset=utf-8",
	"pdf":  "application/pdf",
	"iocs": "text/plain; charset=utf-8",
	"yar":  "text/plain; charset=utf-8",
	"yml":  "text/plain; charset=utf-8",
	"stix": "application/json",
	"pack": "application/zip",
}

// scanJob holds one in-progress or completed scan.
//
// The fields below the core set (FilePath, Mode, the per-request option flags
// and Outputs) carry the request options into the background goroutine and the
// resolved output paths back out to the download handler.
type scanJob struct {
	RulePaths   string
	PluginPaths string
	ID          string    // hex timestamp + random
	FileName    string    // sanitized upload base name
	FilePath    string    // path to the stored upload (inside OutDir)
	Mode        string    // quick | standard | deep
	Carve       bool      // --carve
	Yara        bool      // --yara
	Sigma       bool      // --sigma
	Stix        bool      // --stix
	ReportPack  bool      // --report-pack
	StartedAt   time.Time //
	Queued      bool
	Done        bool              //
	Err         string            //
	Result      *ScanResult       //
	OutDir      string            // temp dir for output files, reaped by the background reaper
	Outputs     map[string]string // format -> absolute path of generated file
	Analysis    webAnalysisSettings
	FinishedAt  time.Time
	readers     int
	removing    bool
}

// These options affect analysis, unlike the per-job export flags. Mode and
// filename are checked separately because format detection uses the filename.
type webAnalysisSettings struct {
	Carve, ExternalTools                            bool
	MinStringLen, MaxDecodeDepth                    int
	MaxArchiveFiles, MaxCarves, MaxPayloadDepth     int
	MaxAnalyzeBytes                                 int64
	IOCAllowlistPath, SimilarityDBPath, IntelDBPath string
}

func analysisSettings(cfg Config, carve bool) webAnalysisSettings {
	return webAnalysisSettings{
		Carve: carve, ExternalTools: false,
		MinStringLen: cfg.MinStringLen, MaxDecodeDepth: cfg.MaxDecodeDepth,
		MaxArchiveFiles: cfg.MaxArchiveFiles, MaxCarves: cfg.MaxCarves, MaxPayloadDepth: cfg.MaxPayloadDepth,
		MaxAnalyzeBytes: cfg.MaxAnalyzeBytes, IOCAllowlistPath: cfg.IOCAllowlistPath,
		SimilarityDBPath: cfg.SimilarityDBPath, IntelDBPath: cfg.IntelDBPath,
	}
}

// Job retention starts when the worker has exited, not when it was queued.
const jobRetention = 30 * time.Minute

// webServer holds all mutable server state.
type webServer struct {
	cfg       Config
	mu        sync.RWMutex
	jobs      map[string]*scanJob // keyed by job.ID
	scanSlots chan struct{}       // manipulated only under mu
	pending   []*scanJob          // FIFO; no goroutine is started until a slot is available
	uploads   int                 // uploads reserve capacity before parsing the body
	closed    bool
	ctx       context.Context
	workers   sync.WaitGroup
	requests  sync.WaitGroup
	downloads int
	responses int
	worker    func(context.Context, Config, string) error // defaults to the isolated scan worker
}

// RunWebServer launches the local web GUI. It blocks until the HTTP server
// exits or ctx is cancelled. The server is intentionally unauthenticated and
// binds to loopback only — it is a single-user local analysis tool — with
// requireLocalOrigin enforcing that the request really came from this machine.
//
// On cancellation it drains in-flight requests, then removes every job's temp
// directory: those hold uploaded malware samples, and leaving them under /tmp
// after Ctrl-C is both a disk leak and a hazard.
func RunWebServer(ctx context.Context, cfg Config) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Force flags appropriate for server context.
	cfg.NoSplash = true
	cfg.NoProgress = true
	cfg.NoColor = true

	srv := &webServer{
		cfg:       cfg,
		ctx:       ctx,
		jobs:      make(map[string]*scanJob),
		scanSlots: make(chan struct{}, min(runtime.GOMAXPROCS(0), maxWebScans)),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleIndex)
	mux.HandleFunc("/api/scan", srv.handleScan)      // POST multipart/form-data
	mux.HandleFunc("/api/result/", srv.handleResult) // GET /api/result/{id}
	mux.HandleFunc("GET /api/compare/{id}", srv.handleCompare)
	mux.HandleFunc("/api/download/", srv.handleDownload) // GET /api/download/{id}/{format}
	local := requireLocalOrigin(mux, cfg.WebPort)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.mu.Lock()
		if srv.closed {
			srv.mu.Unlock()
			webScanBusy(w)
			return
		}
		srv.requests.Add(1)
		srv.mu.Unlock()
		defer srv.requests.Done()
		local.ServeHTTP(w, r)
	})

	reaperDone := make(chan struct{})
	go func() {
		defer close(reaperDone)
		reap := time.NewTicker(time.Minute)
		defer reap.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-reap.C:
				for srv.evictJob(now.Add(-jobRetention)) {
				}
			}
		}
	}()

	addr := fmt.Sprintf("127.0.0.1:%d", cfg.WebPort)
	server := &http.Server{
		Addr:    addr,
		Handler: handler,
		// Slowloris / resource-exhaustion protection. Uploads can be large, so
		// ReadTimeout is generous; WriteTimeout covers report/pack streaming.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
	fmt.Println("[flatscan-web] WARNING: no authentication — loopback requests only")
	fmt.Printf("[flatscan-web] listening on http://localhost:%d\n", cfg.WebPort)
	fmt.Printf("[flatscan-web] open your browser at http://localhost:%d\n", cfg.WebPort)

	shutdownDone := make(chan struct{})
	go func() { //nolint:gosec // G118: ctx is already cancelled here; the graceful drain needs its own deadline
		defer close(shutdownDone)
		<-ctx.Done()
		srv.mu.Lock()
		srv.closed = true
		srv.mu.Unlock()
		fmt.Fprintln(os.Stderr, "\n[flatscan-web] shutting down…")
		// Deliberately detached from ctx: ctx is already cancelled (that is why
		// we are here), so deriving the shutdown deadline from it would abort
		// the graceful drain immediately.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if server.Shutdown(shutdownCtx) != nil {
			_ = server.Close()
		}
	}()

	err := server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}

	cancel()
	<-shutdownDone
	<-reaperDone
	srv.requests.Wait()
	srv.workers.Wait()
	for _, job := range srv.jobs {
		_ = removeWebWorkspace(job.OutDir)
	}

	return err
}

// requireLocalOrigin rejects requests that reach the server under a name other
// than loopback, and requests carrying a cross-origin Origin header.
//
// Binding to 127.0.0.1 keeps remote hosts from connecting directly, but it is
// not a trust boundary on its own: a page the analyst visits can point a
// hostname it controls at 127.0.0.1 (DNS rebinding), after which the browser
// treats that page as same-origin with FlatScan and can read every scan result
// — sample paths, hashes, extracted IOCs, recovered C2 config. Pinning the Host
// header to the loopback names the analyst's own browser would send closes
// that, because the attacker's page cannot send a Host it does not control.
//
// The Origin check is the CSRF half: a cross-site form post to /api/scan is a
// "simple request" that needs no preflight, so the browser would otherwise
// submit it happily.
func requireLocalOrigin(next http.Handler, port int) http.Handler {
	allowedHost := map[string]bool{
		fmt.Sprintf("localhost:%d", port): true,
		fmt.Sprintf("127.0.0.1:%d", port): true,
		fmt.Sprintf("[::1]:%d", port):     true,
	}
	allowedOrigin := map[string]bool{
		fmt.Sprintf("http://localhost:%d", port): true,
		fmt.Sprintf("http://127.0.0.1:%d", port): true,
		fmt.Sprintf("http://[::1]:%d", port):     true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowedHost[r.Host] {
			jsonError(w, "forbidden: this server only accepts requests addressed to localhost", http.StatusForbidden)
			return
		}
		// An absent Origin is normal for same-origin navigations and GETs.
		// A present one must match; anything else is another site calling us.
		if origin := r.Header.Get("Origin"); origin != "" && !allowedOrigin[origin] {
			jsonError(w, "forbidden: cross-origin request rejected", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// setCommonHeaders applies headers shared by every response.
func setCommonHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	// The UI is fully self-contained (inline CSS/JS, no external assets), so a
	// strict CSP is safe and blocks any injected external script/frame. Inline
	// style/script are required by the single-file design.
	h.Set("Content-Security-Policy",
		"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "+
			"img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
}

// jsonError writes a JSON error body with the given status code.
func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// handleIndex serves the embedded single-page UI.
func (s *webServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	setCommonHeaders(w)
	if r.URL.Path != "/" {
		jsonError(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// io.WriteString rather than fmt.Fprint: the page is a fixed string that
	// contains JavaScript operators such as "h%palette.length", which a
	// formatting function would treat as a verb. Nothing here needs formatting.
	_, _ = io.WriteString(w, webUIHTML)
}

// handleScan accepts a multipart upload, registers a job, and kicks off the
// scan in the background. It responds 202 with the new job id immediately.
func (s *webServer) handleScan(w http.ResponseWriter, r *http.Request) {
	setCommonHeaders(w)
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !s.reserveUpload() {
		webScanBusy(w)
		return
	}
	reserved := true
	defer func() {
		if !reserved {
			return
		}
		s.mu.Lock()
		s.uploads--
		s.mu.Unlock()
	}()

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+(8<<20))
	// The body is bounded by MaxBytesReader on the line above, so the parse is
	// not unbounded; the reader rejects anything larger before it is buffered.
	if err := r.ParseMultipartForm(multipartMemory); err != nil { //nolint:gosec // G120: request body already capped by MaxBytesReader
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) || errors.Is(err, multipart.ErrMessageTooLarge) {
			jsonError(w, "upload too large", http.StatusRequestEntityTooLarge)
			return
		}
		jsonError(w, "failed to parse upload: "+err.Error(), http.StatusBadRequest)
		return
	}
	// Remove any multipart spill files once we have copied the upload out; the
	// background scan only ever touches the copy inside the per-job temp dir.
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	file, header, err := r.FormFile("file")
	if err != nil {
		jsonError(w, "no file provided", http.StatusBadRequest)
		return
	}
	defer file.Close() //nolint:errcheck // read-only handle: Close discards nothing
	if header.Size > maxUploadBytes {
		jsonError(w, "upload too large", http.StatusRequestEntityTooLarge)
		return
	}

	mode := strings.ToLower(strings.TrimSpace(r.FormValue("mode")))
	switch mode {
	case "quick", "standard", "deep":
	default:
		mode = "standard"
	}
	boolField := func(name string) bool { return r.FormValue(name) == "true" }

	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		jsonError(w, "failed to allocate job ID", http.StatusInternalServerError)
		return
	}
	jobID := fmt.Sprintf("%x", randomID)
	outDir, err := os.MkdirTemp("", "flatscan_web_"+jobID+"_")
	if err != nil {
		jsonError(w, "failed to create work dir: "+err.Error(), http.StatusInternalServerError)
		return
	}

	fileName := safeFileName(header.Filename)
	inputDir := filepath.Join(outDir, "input")
	if err := os.Mkdir(inputDir, 0o700); err != nil {
		_ = removeWebWorkspace(outDir)
		jsonError(w, "failed to create input directory", http.StatusInternalServerError)
		return
	}
	storageName := fileName
	if !filepath.IsLocal(storageName) || len(storageName) > 200 {
		storageName = "sample.bin"
	}
	filePath := filepath.Join(inputDir, storageName)
	_, copyErr := writeUpload(filePath, file)
	_ = file.Close()
	spillErr := r.MultipartForm.RemoveAll()
	if err := errors.Join(copyErr, spillErr); err != nil {
		// Best-effort cleanup of a partially written upload; the upload error
		// below is what the client needs to see.
		_ = os.RemoveAll(outDir)
		jsonError(w, "failed to store upload: "+err.Error(), http.StatusInternalServerError)
		return
	}

	scanConfig := s.cfg
	switch r.FormValue("scan_rules") {
	case "false":
		scanConfig.RulePaths, scanConfig.PluginPaths = "", ""
	case "true":
		if len(splitPathList(scanConfig.RulePaths))+len(splitPathList(scanConfig.PluginPaths)) == 0 {
			scanConfig.RulePaths = "rules"
		}
	}

	job := &scanJob{
		Queued:      true,
		RulePaths:   scanConfig.RulePaths,
		PluginPaths: scanConfig.PluginPaths,
		ID:          jobID,
		FileName:    fileName,
		FilePath:    filePath,
		Mode:        mode,
		Carve:       boolField("carve"),
		Yara:        boolField("yara"),
		Sigma:       boolField("sigma"),
		Stix:        boolField("stix"),
		ReportPack:  boolField("report_pack"),
		StartedAt:   time.Now(),
		OutDir:      outDir,
		Outputs:     make(map[string]string),
		Analysis:    analysisSettings(scanConfig, boolField("carve")),
	}
	metadata := job.metadata() // no scan has started yet

	s.mu.Lock()
	if s.closed || r.Context().Err() != nil {
		s.mu.Unlock()
		_ = os.RemoveAll(outDir)
		webScanBusy(w)
		return
	}
	s.uploads-- // transfer the workspace reservation to the job
	reserved = false
	s.jobs[jobID] = job
	s.pending = append(s.pending, job)
	s.dispatchScans()
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(metadata)

}

func webScanBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	jsonError(w, "scan service busy; try again shortly", http.StatusServiceUnavailable)
}

// dispatchScans starts FIFO jobs while slots are available. Caller holds mu.
func (s *webServer) dispatchScans() {
	for !s.closed && len(s.pending) > 0 && len(s.scanSlots) < cap(s.scanSlots) {
		job := s.pending[0]
		s.pending[0] = nil
		s.pending = s.pending[1:]
		job.Queued = false
		s.scanSlots <- struct{}{}
		s.workers.Add(1)
		go s.runScan(job)
	}
}

// runScan executes one scan in a background goroutine, writing all artifacts
// inside the job's temp directory and recording the result on the job.
func (s *webServer) runScan(job *scanJob) {
	defer s.workers.Done()
	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	started := job.StartedAt
	if started.IsZero() {
		started = time.Now()
	}
	ctx, cancel := context.WithDeadline(parent, started.Add(webJobTimeout))
	defer cancel()
	cfg := webScanConfig(s.cfg, job)
	worker := s.worker
	if worker == nil {
		worker = runWebWorker
	}
	err := worker(ctx, cfg, job.OutDir)
	var result *ScanResult
	var outputs map[string]string
	if err == nil && ctx.Err() == nil {
		result, outputs, err = loadWebArtifacts(cfg, job.OutDir)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	var message string
	if err != nil {
		message = "scan or report generation failed"
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			message = "scan timed out"
		case errors.Is(err, context.Canceled):
			message = "scan canceled"
		case errors.Is(err, errWebQuota):
			message = errWebQuota.Error()
		}
		result, outputs = nil, nil
		_ = removeWebWorkspace(job.OutDir)
	}
	s.mu.Lock()
	job.Err, job.Result, job.Outputs = message, result, outputs
	job.FinishedAt, job.Done = time.Now(), true
	<-s.scanSlots
	s.dispatchScans()
	s.mu.Unlock()
}

func webScanConfig(base Config, job *scanJob) Config {
	scanCfg := base
	scanCfg.WebMode = false
	scanCfg.DirPath = ""
	scanCfg.FilePath = job.FilePath
	scanCfg.Mode = job.Mode
	scanCfg.RulePaths, scanCfg.PluginPaths = job.RulePaths, job.PluginPaths
	scanCfg.EnableCarving = job.Carve
	scanCfg.ReportMode = "full"
	scanCfg.OutputFormat = "text"

	// Keep every write inside the per-job temp dir. Use fixed storage names;
	// the sanitized upload name is used separately for download metadata.
	scanCfg.HTMLPath = filepath.Join(job.OutDir, "report.html")
	scanCfg.PDFPath = filepath.Join(job.OutDir, "report.pdf")
	scanCfg.CaseID = ""
	scanCfg.CaseDBPath = ""
	scanCfg.BatchJSONPath = ""
	scanCfg.YARAPath, scanCfg.SigmaPath, scanCfg.STIXPath, scanCfg.ReportPackPath = "", "", "", ""
	scanCfg.ExternalTools = false // do not spawn descendants of the deadline-bound worker
	scanCfg.NoProgress, scanCfg.NoSplash, scanCfg.NoColor = true, true, true
	if scanCfg.MaxAnalyzeBytes <= 0 || scanCfg.MaxAnalyzeBytes > 32<<20 {
		scanCfg.MaxAnalyzeBytes = 32 << 20
	}

	scanCfg.JSONPath = filepath.Join(job.OutDir, "report"+".json")
	scanCfg.ReportPath = filepath.Join(job.OutDir, "report"+".txt")
	scanCfg.IOCPath = filepath.Join(job.OutDir, "report"+".iocs.txt")
	if job.Yara {
		scanCfg.YARAPath = filepath.Join(job.OutDir, "report"+".yar")
	}
	if job.Sigma {
		scanCfg.SigmaPath = filepath.Join(job.OutDir, "report"+".yml")
	}
	if job.Stix {
		scanCfg.STIXPath = filepath.Join(job.OutDir, "report"+".stix.json")
	}
	if job.ReportPack {
		scanCfg.ReportPackPath = filepath.Join(job.OutDir, "pack")
	}

	return scanCfg
}

type jobMetadata struct {
	JobID          string `json:"job_id"`
	Mode           string `json:"mode"`
	RulePackPolicy string `json:"rule_pack_policy"`
	RuleStatus     string `json:"rule_status"`
}

// The caller holds s.mu for jobs that may be updated concurrently.
func (job *scanJob) metadata() jobMetadata {
	m := jobMetadata{JobID: job.ID, Mode: job.Mode, RulePackPolicy: "off", RuleStatus: "disabled"}
	if len(splitPathList(job.RulePaths))+len(splitPathList(job.PluginPaths)) == 0 {
		return m
	}
	m.RulePackPolicy = "on"
	switch {
	case !job.Done:
		m.RuleStatus = "pending"
	case job.Err != "" || job.Result == nil:
		m.RuleStatus = "unknown"
	default:
		m.RuleStatus = "not_loaded"
		for _, pack := range job.Result.RulePacks {
			if pack.RulesLoaded > 0 {
				m.RuleStatus = "loaded"
				break
			}
		}
	}
	return m
}

// resultResponse wraps a finished ScanResult with the polling status and the
// list of downloadable artifacts. The embedded pointer promotes every
// ScanResult field to the top level of the JSON object.
type resultResponse struct {
	Mode               string   `json:"mode"`
	Status             string   `json:"status"`
	AvailableDownloads []string `json:"available_downloads"`
	jobMetadata
	*ScanResult
}

// Caller holds s.mu. Published results and output maps are immutable.
func (job *scanJob) completedResponse() resultResponse {
	avail := []string{}
	for _, f := range downloadOrder {
		if _, ok := job.Outputs[f]; ok {
			avail = append(avail, f)
		}
	}
	return resultResponse{Mode: job.Mode, Status: "done", AvailableDownloads: avail, jobMetadata: job.metadata(), ScanResult: job.Result}
}

type comparisonResponse struct {
	SHA256         string         `json:"sha256"`
	Mode           string         `json:"mode"`
	On             resultResponse `json:"on"`
	Off            resultResponse `json:"off"`
	RiskScoreDelta int            `json:"risk_score_delta"`
}

func (s *webServer) compare(id string) (comparisonResponse, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	job := s.jobs[id]
	if job == nil || job.removing || !job.Done || job.Err != "" || job.Result == nil || job.Result.Hashes.SHA256 == "" {
		return comparisonResponse{}, false
	}
	status := job.metadata().RuleStatus
	want := "loaded"
	switch status {
	case "loaded":
		want = "disabled"
	case "disabled":
	default:
		return comparisonResponse{}, false
	}
	sha := job.Result.Hashes.SHA256
	var other *scanJob
	for _, candidate := range s.jobs {
		if candidate.removing || !candidate.Done || candidate.Err != "" || candidate.Result == nil || candidate.Result.Hashes.SHA256 != sha ||
			candidate.Mode != job.Mode || candidate.FileName != job.FileName || candidate.Analysis != job.Analysis ||
			candidate.metadata().RuleStatus != want {
			continue
		}
		if other == nil || candidate.StartedAt.After(other.StartedAt) || (candidate.StartedAt.Equal(other.StartedAt) && candidate.ID > other.ID) {
			other = candidate
		}
	}
	if other == nil {
		return comparisonResponse{}, false
	}
	on, off := job, other
	if status == "disabled" {
		on, off = other, job
	}
	return comparisonResponse{SHA256: sha, Mode: job.Mode, On: on.completedResponse(), Off: off.completedResponse(), RiskScoreDelta: on.Result.RiskScore - off.Result.RiskScore}, true
}

func (s *webServer) comparisonUnavailable(id string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	job := s.jobs[id]
	if job == nil {
		return "This scan is no longer available or was not found."
	}
	if !job.Done || job.Result == nil {
		return "This scan has no completed result."
	}
	status := job.metadata().RuleStatus
	if status == "not_loaded" {
		return "The ON scan did not load any rules. Check Detection provenance."
	}
	var settingsDiffer bool
	for _, other := range s.jobs {
		if other == job || !other.Done || other.Result == nil || job.Result.Hashes.SHA256 == "" || other.Result.Hashes.SHA256 != job.Result.Hashes.SHA256 || other.metadata().RulePackPolicy == job.metadata().RulePackPolicy {
			continue
		}
		if other.Mode != job.Mode || other.FileName != job.FileName || other.Analysis != job.Analysis {
			settingsDiffer = true
			continue
		}
		if other.metadata().RuleStatus == "not_loaded" {
			return "The ON scan did not load any rules. Check Detection provenance."
		}
	}
	if settingsDiffer {
		return "An opposite-setting scan exists, but its mode, filename, or analysis settings differ."
	}
	return "No comparable scan is retained. Scan the same file with identical settings and the opposite Rule packs setting."
}

func (s *webServer) handleCompare(w http.ResponseWriter, r *http.Request) {
	setCommonHeaders(w)
	if !s.reserveResponse() {
		webScanBusy(w)
		return
	}
	defer s.releaseResponse()
	comparison, ok := s.compare(r.PathValue("id"))
	if !ok {
		jsonError(w, s.comparisonUnavailable(r.PathValue("id")), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(comparison)
}

// handleResult reports the status of a job, returning the full result once done.
func (s *webServer) handleResult(w http.ResponseWriter, r *http.Request) {
	setCommonHeaders(w)
	if !s.reserveResponse() {
		webScanBusy(w)
		return
	}
	defer s.releaseResponse()
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/result/"), "/")

	s.mu.RLock()
	job, ok := s.jobs[id]
	var (
		done     bool
		queued   bool
		errStr   string
		fileName string
		started  time.Time
		metadata jobMetadata
		response resultResponse
	)
	ok = ok && !job.removing
	if ok {
		done = job.Done
		queued = job.Queued
		errStr = job.Err
		fileName = job.FileName
		started = job.StartedAt
		metadata = job.metadata()
		if done && errStr == "" {
			response = job.completedResponse()
		}
	}
	s.mu.RUnlock()

	if !ok {
		jsonError(w, "not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	if !done {
		status, stage := "scanning", "scanning…"
		if queued {
			status, stage = "queued", "waiting for a scan slot…"
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(struct {
			jobMetadata
			Status   string `json:"status"`
			FileName string `json:"file_name"`
			Stage    string `json:"stage"`
			Elapsed  string `json:"elapsed"`
		}{metadata, status, fileName, stage, time.Since(started).Round(time.Millisecond).String()})
		return
	}

	if errStr != "" {
		_ = json.NewEncoder(w).Encode(struct {
			jobMetadata
			Status   string `json:"status"`
			Error    string `json:"error"`
			FileName string `json:"file_name"`
		}{metadata, "error", errStr, fileName})
		return
	}

	_ = json.NewEncoder(w).Encode(response)
}

// handleDownload streams a single generated artifact (or a zipped report pack).
func (s *webServer) handleDownload(w http.ResponseWriter, r *http.Request) {
	setCommonHeaders(w)
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/download/"), "/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		jsonError(w, "bad download path", http.StatusBadRequest)
		return
	}
	id, format := parts[0], parts[1]

	s.mu.Lock()
	job := s.jobs[id]
	if job == nil || job.removing {
		s.mu.Unlock()
		jsonError(w, "not found", http.StatusNotFound)
		return
	}
	path, fileName := job.Outputs[format], job.FileName
	if path == "" {
		s.mu.Unlock()
		jsonError(w, "unknown or unavailable format", http.StatusNotFound)
		return
	}
	if s.downloads >= maxWebDownloads {
		s.mu.Unlock()
		webScanBusy(w)
		return
	}
	s.downloads++
	job.readers++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.downloads--
		job.readers--
		s.mu.Unlock()
	}()

	ct := downloadContentType[format]
	if ct == "" {
		ct = "application/octet-stream"
	}
	f, err := os.Open(path)
	if err != nil {
		jsonError(w, "file unavailable", http.StatusNotFound)
		return
	}
	defer f.Close() //nolint:errcheck // read-only handle: Close discards nothing

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, webDownloadName(fileName, format)))
	_, _ = io.Copy(w, f)
}

// zipDir streams a deflate zip of every file under dir to w.
//
// The writer is closed explicitly rather than via defer: zip.Writer.Close
// writes the central directory, so discarding its error would hand the analyst
// a truncated archive that reports as a successful download.
func zipDir(w io.Writer, dir string) (err error) {
	zw := zip.NewWriter(w)
	defer func() {
		closeErr := zw.Close()
		if err == nil {
			err = closeErr
		}
	}()
	// dir is a per-job temp directory created by FlatScan and written only by
	// FlatScan's own report writers; no untrusted process places symlinks in it,
	// so the TOCTOU pattern gosec warns about is not reachable here.
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		src, err := os.Open(path) //nolint:gosec // G122: walks a FlatScan-owned temp dir, not an attacker-writable tree
		if err != nil {
			return err
		}
		defer src.Close() //nolint:errcheck // read-only handle: Close discards nothing
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		hdr.Method = zip.Deflate
		dst, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = io.Copy(dst, src)
		return err
	})
}

// writeUpload copies an uploaded multipart file to dst.
//
// Close is checked, not deferred-and-discarded: it is where buffered data is
// flushed and where ENOSPC surfaces. Reporting success on a partially written
// sample would mean scanning a truncated file and reporting a verdict on bytes
// the uploader never sent.
func writeUpload(dst string, src multipart.File) (n int64, err error) {
	out, err := os.Create(dst)
	if err != nil {
		return 0, err
	}
	defer func() {
		closeErr := out.Close()
		if err == nil {
			err = closeErr
		}
	}()
	return io.Copy(out, src)
}

// safeFileName strips path separators and parent-directory traversal so an
// uploaded filename can never escape the per-job temp directory. It also drops
// control characters and double-quotes so the name is safe to embed in a
// Content-Disposition header (no header injection or disposition breakout).
func safeFileName(name string) string {
	name = strings.ReplaceAll(name, "..", "")
	name = strings.ReplaceAll(name, "\\", "/")
	base := filepath.Base(name)
	base = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`"/:<>|?*`, r) {
			return -1
		}
		return r
	}, base)
	base = strings.TrimSpace(base)
	base = strings.TrimLeft(base, ".")
	if base == "" {
		base = "upload.bin"
	}
	return base
}

// randBytes returns n cryptographically-random bytes, falling back to a
// time-derived value only if the system RNG is unavailable.
func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		seed := time.Now().UnixNano()
		for i := range b {
			// Deliberate byte extraction from the seed, not a lossy narrowing
			// of a meaningful quantity.
			b[i] = byte(seed >> (uint(i) * 8)) //nolint:gosec // G115: intentional byte slicing of the fallback seed
		}
	}
	return b
}
