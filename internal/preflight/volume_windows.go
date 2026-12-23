//go:build windows

package preflight

import (
	"errors"
	"golang.org/x/sys/windows"
	"strings"
	"unsafe"
)

var volumeKernel = windows.NewLazySystemDLL("kernel32.dll")
var getVolumePath = volumeKernel.NewProc("GetVolumePathNameW")
var getVolumeName = volumeKernel.NewProc("GetVolumeNameForVolumeMountPointW")

func volumeIdentity(path string) (string, error) {
	existing, e := existingVolumePath(path)
	if e != nil {
		return "", e
	}
	p, e := windows.UTF16PtrFromString(existing)
	if e != nil {
		return "", e
	}
	if e = getVolumePath.Find(); e != nil {
		return "", e
	}
	if e = getVolumeName.Find(); e != nil {
		return "", e
	}
	mount := make([]uint16, 32768)
	ok, _, callErr := getVolumePath.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&mount[0])), uintptr(len(mount)))
	if ok == 0 {
		if callErr != windows.ERROR_SUCCESS {
			return "", callErr
		}
		return "", errors.New("volume path unavailable")
	}
	name := make([]uint16, 1024)
	ok, _, callErr = getVolumeName.Call(uintptr(unsafe.Pointer(&mount[0])), uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)))
	if ok == 0 {
		if callErr != windows.ERROR_SUCCESS {
			return "", callErr
		}
		return "", errors.New("volume identity unavailable")
	}
	id := windows.UTF16ToString(name)
	if id == "" {
		return "", errors.New("empty volume identity")
	}
	return strings.ToLower(id), nil
}
