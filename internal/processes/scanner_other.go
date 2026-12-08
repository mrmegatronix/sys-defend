//go:build !linux && !windows

package processes

func enumerateOSProcesses() []ProcessEntry { return nil }
