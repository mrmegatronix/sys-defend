//go:build !linux && !windows

package software

import (
	"context"

	"github.com/mrmegatronix/sys-defend/internal/engine"
	"github.com/mrmegatronix/sys-defend/internal/facts"
)

func checkFirmwareAndDrivers(_ context.Context, _ *facts.HostFacts) []engine.Finding {
	return nil
}
