//go:build windows

package jobs

import (
	"os/exec"
	"strconv"
	"time"
)

func configureCmd(cmd *exec.Cmd) {
	// No process-group SysProcAttr setup required on Windows; tree termination uses taskkill /T.
}

// killProcessTree forcefully terminates the child process and any descendants on Windows.
func killProcessTree(cmd *exec.Cmd, waitDone <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid <= 0 {
		return
	}

	if err := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run(); err != nil {
		_ = cmd.Process.Kill()
	}

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-waitDone:
	case <-timer.C:
		_ = cmd.Process.Kill()
	}
}
