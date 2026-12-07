//go:build !linux && !windows

package facts

import (
	"context"
	"os"
	"runtime"
	"time"

	"github.com/mrmegatronix/sys-defend/internal/engine"
)

func collectOS(_ context.Context) *HostFacts {
	hostname, _ := os.Hostname()
	return &HostFacts{
		Host: engine.HostSummary{
			Hostname: hostname,
			OS:       runtime.GOOS,
			Arch:     runtime.GOARCH,
		},
		Privilege:   engine.PrivilegeNone,
		CollectedAt: time.Now().UTC(),
	}
}
