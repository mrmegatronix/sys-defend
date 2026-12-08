//go:build windows

package app

import (
	"os"
	"os/exec"
	"path/filepath"
)

func openAppWindow(url, profileDir string) error {
	_ = os.MkdirAll(profileDir, 0o700)

	progFiles := os.Getenv("ProgramFiles")
	progFiles86 := os.Getenv("ProgramFiles(x86)")
	localApp := os.Getenv("LOCALAPPDATA")

	candidates := []string{
		filepath.Join(progFiles86, "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(progFiles, "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(progFiles, "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(progFiles86, "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(localApp, "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(progFiles, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
	}

	for _, path := range candidates {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err == nil {
			cmd := exec.Command(
				path,
				"--app="+url,
				"--window-size=1600,960",
				"--user-data-dir="+profileDir,
				"--no-first-run",
				"--no-default-browser-check",
			)
			if err := cmd.Start(); err == nil {
				return cmd.Wait()
			}
		}
	}

	// Fallback to default Windows URL handler
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	select {}
}
