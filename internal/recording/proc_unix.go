//go:build !windows

package recording

import (
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
)

const (
	defaultStopGracePeriod = 10 * time.Second
	unixTermGracePeriod    = 2 * time.Second
)

func configureRecordingCmd(cmd *exec.Cmd) (io.Closer, error) {
	if cmd == nil {
		return nil, nil
	}
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	return nil, nil
}

// stopRecordingProcess sends SIGINT to the recording process group (-pgid) so
// MP4 moov atoms finalize cleanly, escalating to SIGTERM and then SIGKILL if
// the process fails to exit within the grace period.
func stopRecordingProcess(cmd *exec.Cmd, signalClose io.Closer, waitDone <-chan struct{}, grace time.Duration) bool {
	if signalClose != nil {
		_ = signalClose.Close()
	}
	if cmd == nil || cmd.Process == nil {
		return false
	}
	pid := cmd.Process.Pid
	if pid <= 0 {
		return false
	}
	if grace <= 0 {
		grace = defaultStopGracePeriod
	}

	if err := syscall.Kill(-pid, syscall.SIGINT); err != nil && errors.Is(err, syscall.ESRCH) {
		select {
		case <-waitDone:
			return false
		default:
		}
	}

	sigintTimer := time.NewTimer(grace)
	defer sigintTimer.Stop()
	select {
	case <-waitDone:
		return false
	case <-sigintTimer.C:
	}

	_ = syscall.Kill(-pid, syscall.SIGTERM)

	sigtermTimer := time.NewTimer(unixTermGracePeriod)
	defer sigtermTimer.Stop()
	select {
	case <-waitDone:
		return false
	case <-sigtermTimer.C:
	}

	_ = syscall.Kill(-pid, syscall.SIGKILL)
	return true
}

// isExpectedInterruptExit reports whether err reflects a normal SIGINT or exit-130
// termination after requesting a recording process to finalize and stop.
func isExpectedInterruptExit(err error) bool {
	if err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	if exitErr.ExitCode() == 130 {
		return true
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
		return ws.Signaled() && ws.Signal() == syscall.SIGINT
	}
	return false
}
