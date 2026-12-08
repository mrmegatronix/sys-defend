//go:build windows

package storage

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func listDisks() []DiskInfo {
	var disks []DiskInfo
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := fmt.Sprintf("%c:\\", 'A'+i)
		p, err := syscall.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		driveType := windows.GetDriveType(p)
		// Only fixed (3) or removable (2) local drives
		if driveType != windows.DRIVE_FIXED && driveType != windows.DRIVE_REMOVABLE {
			continue
		}
		var freeAvail, totalBytes, totalFree uint64
		if err := windows.GetDiskFreeSpaceEx(p, &freeAvail, &totalBytes, &totalFree); err != nil || totalBytes == 0 {
			continue
		}
		_ = unsafe.Sizeof(freeAvail)
		used := totalBytes - totalFree
		usedPct := (float64(used) / float64(totalBytes)) * 100.0
		freePct := (float64(totalFree) / float64(totalBytes)) * 100.0
		disks = append(disks, DiskInfo{
			Mount:      root,
			TotalBytes: totalBytes,
			FreeBytes:  totalFree,
			UsedBytes:  used,
			UsedPct:    usedPct,
			FreePct:    freePct,
		})
	}
	return disks
}
