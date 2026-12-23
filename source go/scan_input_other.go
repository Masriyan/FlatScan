//go:build !unix

package main

import "os"

func openScanInput(path string) (*os.File, error) { return os.Open(path) }
