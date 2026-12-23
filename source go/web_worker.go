package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

const webWorkerArg = "--internal-web-worker"
const webQuotaExit = 3

var errWebQuota = errors.New("scan exceeded the web result or artifact limit")

// Use the same executable for the worker, without going through CLI flag
// parsing or starting a second HTTP server. This is not an OS sandbox.
func init() {
	if len(os.Args) == 2 && os.Args[1] == webWorkerArg {
		var cfg Config
		if json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&cfg) != nil {
			os.Exit(1)
		}
		if err := writeWebArtifacts(cfg); err != nil {
			if errors.Is(err, errWebQuota) {
				os.Exit(webQuotaExit)
			}
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func runWebWorker(ctx context.Context, cfg Config, workspace string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	workspace, err = filepath.Abs(workspace)
	if err != nil {
		return err
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, binary, webWorkerArg) //nolint:gosec // fixed argument, current FlatScan executable
	cmd.Stdin = bytes.NewReader(data)
	// Keep parser snapshots and other temporary writes in the job workspace;
	// leave cwd unchanged so configured rule and database inputs still resolve.
	cmd.Env = append(cmd.Environ(), "TMPDIR="+workspace, "TMP="+workspace, "TEMP="+workspace,
		"GOMEMLIMIT=256MiB", "GOMAXPROCS=1")
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == webQuotaExit {
			return errWebQuota
		}
		return err
	}
	return nil
}

func writeWebArtifacts(cfg Config) error {
	// The basic scan writes JSON; check its size before rendering the other
	// formats, which may each allocate additional buffers.
	base := cfg
	base.HTMLPath, base.PDFPath, base.ReportPackPath = "", "", ""
	result, err := RunConfiguredScan(base)
	if err != nil {
		return err
	}
	if err := checkWebBytes(cfg.JSONPath, maxWebResult); err != nil {
		return err
	}
	for _, report := range []struct {
		path  string
		write func(string, ScanResult) error
	}{{cfg.HTMLPath, WriteHTMLReport}, {cfg.PDFPath, WritePDFReport}} {
		if err := report.write(report.path, result); err != nil {
			_ = os.Remove(report.path)
		}
	}
	if cfg.ReportPackPath != "" {
		if err := WriteReportPack(cfg.ReportPackPath, result, cfg); err != nil {
			return err
		}
		if err := checkWebTree(cfg.ReportPackPath, maxWebArtifacts); err != nil {
			return err
		}
		path := cfg.ReportPackPath + ".zip"
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		err = zipDir(f, cfg.ReportPackPath)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if err := os.RemoveAll(cfg.ReportPackPath); err != nil {
			return err
		}
	}
	return nil
}

func checkWebBytes(path string, limit int64) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return errWebQuota
	}
	return nil
}

func checkWebTree(dir string, limit int64) error {
	return filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		limit -= info.Size()
		if !info.Mode().IsRegular() || limit < 0 {
			return errWebQuota
		}
		return nil
	})
}

func loadWebArtifacts(cfg Config, workspace string) (*ScanResult, map[string]string, error) {
	// Discard the sample after analysis. The path metadata remains available.
	if err := os.RemoveAll(filepath.Dir(cfg.FilePath)); err != nil {
		return nil, nil, err
	}
	if err := checkWebTree(workspace, maxWebArtifacts); err != nil {
		return nil, nil, err
	}
	if err := checkWebBytes(cfg.JSONPath, maxWebResult); err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(cfg.JSONPath)
	if err != nil {
		return nil, nil, err
	}
	var result ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, nil, err
	}
	outputs := make(map[string]string)
	for format, path := range map[string]string{
		"json": cfg.JSONPath, "txt": cfg.ReportPath, "iocs": cfg.IOCPath,
		"html": cfg.HTMLPath, "pdf": cfg.PDFPath, "yar": cfg.YARAPath,
		"yml": cfg.SigmaPath, "stix": cfg.STIXPath,
	} {
		if path != "" && checkWebBytes(path, maxWebArtifacts) == nil {
			outputs[format] = path
		}
	}
	if cfg.ReportPackPath != "" && checkWebBytes(cfg.ReportPackPath+".zip", maxWebArtifacts) == nil {
		outputs["pack"] = cfg.ReportPackPath + ".zip"
	}
	return &result, outputs, nil
}
