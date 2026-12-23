package liveexperiment

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

func processResources(pid int) map[string]any {
	out := map[string]any{"available": false}
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if e != nil {
		return out
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil {
		out["cpu_ms"] = float64((uint64(kernel.HighDateTime)<<32|uint64(kernel.LowDateTime))+(uint64(user.HighDateTime)<<32|uint64(user.LowDateTime))) / 10000
	}
	// PROCESS_MEMORY_COUNTERS from the Windows PSAPI ABI (SIZE_T is uintptr).
	var mem struct {
		Size                                                                                                                             uint32
		PageFaults                                                                                                                       uint32
		PeakWorkingSet, WorkingSet, QuotaPeakPagedPool, QuotaPagedPool, QuotaPeakNonPagedPool, QuotaNonPagedPool, Pagefile, PeakPagefile uintptr
	}
	mem.Size = uint32(unsafe.Sizeof(mem))
	ok, _, _ := windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo").Call(uintptr(h), uintptr(unsafe.Pointer(&mem)), uintptr(mem.Size))
	if ok != 0 {
		out["peak_working_set_bytes"] = uint64(mem.PeakWorkingSet)
		out["available"] = true
	}
	return out
}
