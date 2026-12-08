package app

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/server"
)

// Options controls desktop app launch behavior.
type Options struct {
	Addr       string
	DataDir    string
	IntelPath  string
	LedgerDir  string
	ServerCfg  server.Config
	NoBrowser  bool
}

// Run starts (or connects to an existing) local sys-defend server and opens it
// in a dedicated chromeless desktop application window.
func Run(opts Options) error {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:8765"
	}
	if opts.DataDir == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			opts.DataDir = filepath.Join(home, ".sys-defend")
		} else {
			opts.DataDir = ".sys-defend"
		}
	}
	_ = os.MkdirAll(opts.DataDir, 0o700)

	// If sys-defend is already running on opts.Addr, reuse it and open the window.
	if isHealthy("http://" + opts.Addr + "/api/health") {
		url := "http://" + opts.Addr
		fmt.Printf("sys-defend already running on %s — opening desktop window\n", url)
		if opts.NoBrowser {
			return nil
		}
		return openAppWindow(url, filepath.Join(opts.DataDir, "app-profile"))
	}

	ln, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		// Fallback to an ephemeral loopback port if default port is occupied by another app.
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("failed binding local app server: %w", err)
		}
	}
	actualAddr := ln.Addr().String()
	url := "http://" + actualAddr

	cfg := opts.ServerCfg
	cfg.Addr = actualAddr
	cfg.DataDir = opts.DataDir
	if opts.IntelPath != "" {
		cfg.IntelPath = opts.IntelPath
	}
	if opts.LedgerDir != "" {
		cfg.LedgerDir = opts.LedgerDir
	}

	srv, err := server.New(cfg)
	if err != nil {
		_ = ln.Close()
		return err
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	// Wait briefly for server readiness
	for i := 0; i < 30; i++ {
		if isHealthy(url + "/api/health") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	fmt.Printf("sys-defend App running at %s\n", url)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	winStart := time.Now()
	winDone := make(chan error, 1)
	if !opts.NoBrowser {
		go func() {
			winDone <- openAppWindow(url, filepath.Join(opts.DataDir, "app-profile"))
		}()
	}

	for {
		select {
		case <-sigCh:
			goto shutdown
		case err := <-errCh:
			if err != nil {
				return err
			}
			goto shutdown
		case <-winDone:
			// If browser returned immediately (<3s), it handed off the window to an existing
			// browser process — keep the local server alive until SIGINT/SIGTERM.
			if time.Since(winStart) < 3*time.Second {
				winDone = nil
				continue
			}
			goto shutdown
		}
	}

shutdown:
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	return nil
}

func isHealthy(healthURL string) bool {
	c := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := c.Get(healthURL)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
