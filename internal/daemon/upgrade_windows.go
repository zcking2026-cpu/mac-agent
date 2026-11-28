//go:build windows

package daemon

// ExecOrRollback is a no-op stub on Windows where in-place syscall.Exec is unavailable.
func ExecOrRollback(_ string, _, _ []string) error {
	return nil
}
