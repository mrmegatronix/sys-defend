//go:build windows

package processes

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func enumerateOSProcesses() []ProcessEntry {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}

	var out []ProcessEntry
	for {
		pid := int(pe.ProcessID)
		ppid := int(pe.ParentProcessID)
		name := windows.UTF16ToString(pe.ExeFile[:])
		exePath := queryProcessPath(pe.ProcessID)
		out = append(out, ProcessEntry{
			PID:     pid,
			PPID:    ppid,
			Name:    name,
			ExePath: exePath,
		})
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out
}

func queryProcessPath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 512)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}
