//go:build windows

package recording

import (
	"errors"
	"io"
	"os/exec"
	"strconv"
	"time"
)

const (
	defaultStopGracePeriod = 10 * time.Second
	windowsKillWaitPeriod  = 2 * time.Second
)

func configureRecordingCmd(cmd *exec.Cmd) (io.Closer, error) {
	if cmd == nil {
		return nil, nil
	}
	// Provide a stdin signal pipe so test/helper subprocesses on Windows can
	// observe EOF and finalize output files cleanly before process termination.
	pw, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	return pw, nil
}

// stopRecordingProcess closes the stdin signal pipe so Windows helper processes
// can flush final bytes cleanly, falling back to taskkill /T /F and Process.Kill
// if the child does not exit within grace.
func stopRecordingProcess(cmd *exec.Cmd, signalClose io.Closer, waitDone <-chan struct{}, grace time.Duration) bool {
	if signalClose != nil {
		_ = signalClose.Close()
	}
	if cmd == nil || cmd.Process == nil {
		return false
	}
	if grace <= 0 {
		grace = defaultStopGracePeriod
	}

	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-waitDone:
		return false
	case <-timer.C:
	}

	pid := cmd.Process.Pid
	if pid > 0 {
		if err := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run(); err != nil {
			_ = cmd.Process.Kill()
		}
	} else {
		_ = cmd.Process.Kill()
	}

	killTimer := time.NewTimer(windowsKillWaitPeriod)
	defer killTimer.Stop()
	select {
	case <-waitDone:
	case <-killTimer.C:
		_ = cmd.Process.Kill()
	}
	return true
}

// isExpectedInterruptExit reports whether err reflects exit code 130 (SIGINT convention)
// after requesting a recording process to finalize and stop.
func isExpectedInterruptExit(err error) bool {
	if err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	return exitErr.ExitCode() == 130
}
