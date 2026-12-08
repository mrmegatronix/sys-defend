//go:build windows

package safeexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// ResolveTrustedBinary resolves executables strictly from Windows system directories
// (System32, SysWOW64, OpenSSH) or WindowsApps for winget.
func ResolveTrustedBinary(name string) (string, error) {
	if filepath.IsAbs(name) {
		if info, err := os.Stat(name); err == nil && info.Mode().IsRegular() {
			return name, nil
		}
		return "", fmt.Errorf("binary %q not found", name)
	}

	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	dirs := []string{
		filepath.Join(sysRoot, "System32"),
		filepath.Join(sysRoot, "SysWOW64"),
		filepath.Join(sysRoot, "System32", "OpenSSH"),
	}
	if strings.EqualFold(name, "winget") || strings.EqualFold(name, "winget.exe") {
		if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
			dirs = append(dirs, filepath.Join(localApp, "Microsoft", "WindowsApps"))
		}
	}

	candidates := []string{name}
	if !strings.HasSuffix(strings.ToLower(name), ".exe") {
		candidates = append(candidates, name+".exe")
	}

	for _, dir := range dirs {
		for _, c := range candidates {
			p := filepath.Join(dir, c)
			if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("trusted binary %q not found in system directories", name)
}

func sanitizedEnv() []string {
	env := os.Environ()
	env = append(env, "NoDefaultCurrentDirectoryInExePath=1")
	return env
}

func configureProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
	}
}

func killProcGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// OpenRegularNoFollow opens path with FILE_FLAG_OPEN_REPARSE_POINT and validates
// post-open that it is a regular file (not a symlink/junction/reparse point).
func OpenRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, nil, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, nil, err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("%s is a reparse point or directory", path)
	}
	f := os.NewFile(uintptr(h), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, info, nil
}

// DeviceID returns false on Windows (mount-boundary device tracking is Unix-only).
func DeviceID(_ string) (uint64, bool) {
	return 0, false
}
