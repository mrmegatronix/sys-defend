//go:build !windows

package app

import (
	"fmt"
	"os"
	"os/exec"
)

func openAppWindow(url, profileDir string) error {
	_ = os.MkdirAll(profileDir, 0o700)

	// Prefer Chromium-based browsers in dedicated chromeless --app window mode
	// with an isolated profile so cmd.Wait() stays attached until the app window closes.
	browsers := []string{
		"google-chrome",
		"google-chrome-stable",
		"chromium",
		"chromium-browser",
		"brave-browser",
		"microsoft-edge",
		"microsoft-edge-stable",
	}
	for _, bin := range browsers {
		if path, err := exec.LookPath(bin); err == nil {
			cmd := exec.Command(
				path,
				"--app="+url,
				"--window-size=1600,960",
				"--class=sys-defend",
				"--user-data-dir="+profileDir,
				"--no-first-run",
				"--no-default-browser-check",
			)
			if err := cmd.Start(); err == nil {
				return cmd.Wait()
			}
		}
	}

	// Fallback: open in default desktop browser and keep server alive until Ctrl+C.
	if opener, err := exec.LookPath("xdg-open"); err == nil {
		_ = exec.Command(opener, url).Start()
		select {}
	}
	fmt.Printf("Open %s in your browser (press Ctrl+C to stop)\n", url)
	select {}
}
