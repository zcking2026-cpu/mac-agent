//go:build windows

package daemon

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	modKernel32            = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceEx = modKernel32.NewProc("GetDiskFreeSpaceExW")
)

// DiskFreeBytes returns available caller-accessible bytes on the volume containing path.
func DiskFreeBytes(path string) (uint64, error) {
	target := existingDirForStat(path)
	ptr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return 0, fmt.Errorf("encode path %q: %w", target, err)
	}
	var freeBytesAvailable, totalBytes, totalFreeBytes uint64
	r1, _, callErr := procGetDiskFreeSpaceEx.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(unsafe.Pointer(&freeBytesAvailable)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFreeBytes)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("GetDiskFreeSpaceExW %q: %w", target, callErr)
	}
	return freeBytesAvailable, nil
}
