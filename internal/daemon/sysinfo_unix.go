//go:build !windows

package daemon

import (
	"fmt"
	"syscall"
)

// DiskFreeBytes returns available unprivileged bytes on the filesystem containing path.
func DiskFreeBytes(path string) (uint64, error) {
	target := existingDirForStat(path)
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		return 0, fmt.Errorf("statfs %q: %w", target, err)
	}
	if st.Bsize <= 0 {
		return 0, nil
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
