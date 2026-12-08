//go:build !linux && !windows

package storage

func listDisks() []DiskInfo { return nil }
