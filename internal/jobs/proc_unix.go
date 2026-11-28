//go:build !windows

package jobs

import (
	"os/exec"
	"syscall"
	"time"
)

const unixKillGracePeriod = 5 * time.Second

func configureCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

// killProcessTree sends SIGTERM to the entire process group (-pgid), waits up to
// 5 seconds for waitDone to close, and escalates to SIGKILL on -pgid if still alive.
func killProcessTree(cmd *exec.Cmd, waitDone <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid <= 0 {
		return
	}

	_ = syscall.Kill(-pid, syscall.SIGTERM)

	timer := time.NewTimer(unixKillGracePeriod)
	defer timer.Stop()

	select {
	case <-waitDone:
		return
	case <-timer.C:
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}
