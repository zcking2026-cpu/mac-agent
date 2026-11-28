//go:build !windows

package envmgr

import "syscall"

func diskFreeBytes(target string) uint64 {
	dir := existingDirForStat(target)
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil || st.Bsize <= 0 {
		return 0
	}
	return uint64(st.Bavail) * uint64(st.Bsize)
}
