package safeexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const DefaultMaxOutputBytes = 4 * 1024 * 1024 // 4 MiB cap per subprocess stream

// RunResult holds bounded output from a trusted system command.
type RunResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Run resolves a command from trusted system directories only, enforces a
// sanitized environment (LC_ALL=C on Unix, safe DLL search on Windows),
// bounds stdout/stderr to prevent OOM, and kills the full process group on timeout.
func Run(ctx context.Context, timeout time.Duration, name string, args ...string) (RunResult, error) {
	binPath, err := ResolveTrustedBinary(name)
	if err != nil {
		return RunResult{}, err
	}
	return RunPath(ctx, timeout, binPath, args...)
}

// RunPath executes an already-resolved binary path with bounded output and process-group cleanup.
func RunPath(ctx context.Context, timeout time.Duration, binPath string, args ...string) (RunResult, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, binPath, args...)
	cmd.Env = sanitizedEnv()
	configureProcGroup(cmd)

	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit = DefaultMaxOutputBytes
	stderrBuf.limit = DefaultMaxOutputBytes
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return RunResult{}, err
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-cctx.Done():
		killProcGroup(cmd)
		<-done
		waitErr = cctx.Err()
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return RunResult{
		Stdout:   stdoutBuf.buf.Bytes(),
		Stderr:   stderrBuf.buf.Bytes(),
		ExitCode: exitCode,
	}, waitErr
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int64
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - int64(l.buf.Len())
	if rem <= 0 {
		return len(p), nil
	}
	if int64(len(p)) > rem {
		_, _ = l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

// ReadRegularNoFollow opens path without following symlinks, validates post-open
// that it is a regular file (preventing Lstat->Open TOCTOU and FIFO hangs),
// and reads at most maxBytes.
func ReadRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, info, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds max size %d bytes", maxBytes)
	}
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeded read limit %d bytes", maxBytes)
	}
	return data, nil
}

// AtomicWriteFile writes data to a 0600 temporary file in the same directory
// and atomically renames it into place, preventing symlink overwrites and 0666 exposure.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := "."
	if idx := strings.LastIndexAny(path, `/\`); idx >= 0 {
		dir = path[:idx]
		if dir == "" {
			dir = "/"
		}
	}
	tmp, err := os.CreateTemp(dir, ".sys-defend-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// SummarizeList returns a comma-separated summary capped to limit items.
func SummarizeList(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(items[:limit], ", "), len(items)-limit)
}
