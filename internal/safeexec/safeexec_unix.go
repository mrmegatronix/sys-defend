//go:build !windows

package safeexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

var trustedUnixDirs = []string{
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

// ResolveTrustedBinary locates an executable exclusively within fixed trusted
// system directories and verifies neither the directory nor binary is world-writable.
func ResolveTrustedBinary(name string) (string, error) {
	if filepath.IsAbs(name) {
		if err := verifyTrustedFile(name); err != nil {
			return "", err
		}
		return name, nil
	}
	for _, dir := range trustedUnixDirs {
		dInfo, err := os.Stat(dir)
		if err != nil || !dInfo.IsDir() || dInfo.Mode().Perm()&0o002 != 0 {
			continue
		}
		cand := filepath.Join(dir, name)
		if err := verifyTrustedFile(cand); err == nil {
			return cand, nil
		}
	}
	return "", fmt.Errorf("trusted binary %q not found in %v", name, trustedUnixDirs)
}

func verifyTrustedFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", path)
	}
	if info.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("%s is world-writable", path)
	}
	return nil
}

func sanitizedEnv() []string {
	env := os.Environ()
	env = append(env, "LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
	return env
}

func configureProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcGroup(cmd *exec.Cmd) {
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// OpenRegularNoFollow opens path with O_NOFOLLOW|O_NONBLOCK and verifies post-open
// via f.Stat() that the descriptor is a regular file (blocking symlinks, FIFOs, devices).
func OpenRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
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

// DeviceID returns the mount device ID (st_dev) for path to enforce same-filesystem walks.
func DeviceID(path string) (uint64, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true
}
