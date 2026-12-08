//go:build linux

package storage

import "syscall"

func listDisks() []DiskInfo {
	mounts := []string{"/", "/home", "/var"}
	seen := map[uint64]bool{}
	var disks []DiskInfo
	for _, m := range mounts {
		var st syscall.Statfs_t
		if err := syscall.Statfs(m, &st); err != nil || st.Blocks == 0 {
			continue
		}
		fsid := uint64(st.Fsid.X__val[0])<<32 | uint64(uint32(st.Fsid.X__val[1]))
		if seen[fsid] {
			continue
		}
		seen[fsid] = true
		total := st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		used := total - free
		disks = append(disks, DiskInfo{
			Mount:      m,
			TotalBytes: total,
			FreeBytes:  free,
			UsedBytes:  used,
			UsedPct:    (float64(used) / float64(total)) * 100.0,
			FreePct:    (float64(free) / float64(total)) * 100.0,
		})
	}
	return disks
}
