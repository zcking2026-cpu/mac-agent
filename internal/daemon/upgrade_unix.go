//go:build !windows

package daemon

import (
	"os"
	"syscall"
)

// ExecOrRollback replaces the current daemon process image with targetExe via syscall.Exec.
// If exec fails, it attempts a best-effort rollback from targetExe+".prev" and retries once.
func ExecOrRollback(targetExe string, args, env []string) error {
	return execOrRollbackWith(targetExe, args, env, syscall.Exec, os.Rename)
}
