package jobs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

func TestCheckSudoBlockedCatchesEscalationWithoutFalsePositives(t *testing.T) {
	blocked := []struct {
		name    string
		command string
		argv    []string
	}{
		{name: "direct sudo command", command: "sudo ls"},
		{name: "absolute sudo path", command: "/usr/bin/sudo xcodebuild -version"},
		{name: "chained sudo after &&", command: "echo ok && sudo rm -rf /tmp/x"},
		{name: "chained sudo after semicolon", command: "echo ok; sudo id"},
		{name: "piped sudo", command: "echo y | sudo -S id"},
		{name: "env prefix before sudo", command: "env FOO=1 sudo bar"},
		{name: "env -i prefix before /usr/bin/sudo", command: "/usr/bin/env -i FOO=1 /usr/bin/sudo bar"},
		{name: "su dash root", command: "su - root"},
		{name: "doas id", command: "doas id"},
		{name: "shell if/then sudo", command: "if true; then sudo id; fi"},
		{name: "subshell command substitution sudo", command: "echo $(sudo id)"},
		{name: "osascript administrator privileges", command: `osascript -e 'do shell script "id" with administrator privileges'`},
		{name: "osascript uppercase admin privileges", command: `osascript -e 'do shell script "id" WITH   ADMINISTRATOR PRIVILEGES'`},
		{name: "argv direct sudo", argv: []string{"sudo", "ls"}},
		{name: "argv env sudo", argv: []string{"env", "FOO=1", "sudo", "bar"}},
		{name: "argv shell -c sudo", argv: []string{"/bin/sh", "-c", "echo ok && sudo id"}},
		{name: "argv osascript admin privileges", argv: []string{"osascript", "-e", `do shell script "id" with administrator privileges`}},
		{name: "argv /usr/bin/osascript admin privileges", argv: []string{"/usr/bin/osascript", "-e", `do shell script "id" with administrator privileges`}},
		{name: "leading stdin redirection before sudo", command: "</dev/null sudo id"},
		{name: "leading fd stderr redirection before sudo", command: "2>/dev/null sudo id"},
		{name: "leading stdout redirection with space before sudo", command: "> /tmp/out sudo id"},
		{name: "leading 2>&1 redirection before sudo", command: "2>&1 sudo id"},
		{name: "leading &>/dev/null redirection before sudo", command: "&>/dev/null sudo id"},
		{name: "zsh -o noglob -c sudo", command: `zsh -o noglob -c "sudo id"`},
		{name: "zsh +o noglob -lc sudo", command: `zsh +o noglob -lc "sudo id"`},
		{name: "bash -O extglob -c sudo", command: `bash -O extglob -c "sudo id"`},
		{name: "argv zsh -o noglob -c sudo", argv: []string{"zsh", "-o", "noglob", "-c", "sudo id"}},
		{name: "argv bash -O extglob -c sudo", argv: []string{"bash", "-O", "extglob", "-c", "sudo id"}},
		{name: "exec -a fake sudo", command: "exec -a fake sudo id"},
		{name: "argv exec -a fake sudo", argv: []string{"exec", "-a", "fake", "sudo", "id"}},
		{name: "env -P /usr/bin sudo", command: "env -P /usr/bin sudo id"},
		{name: "argv env -P /usr/bin sudo", argv: []string{"env", "-P", "/usr/bin", "sudo", "id"}},
		{name: "env -C /tmp sudo", command: "env -C /tmp sudo id"},
	}

	for _, tc := range blocked {
		t.Run("blocked/"+tc.name, func(t *testing.T) {
			err := CheckSudoBlocked(tc.command, tc.argv)
			if !errors.Is(err, ErrSudoBlocked) {
				t.Fatalf("CheckSudoBlocked(%q, %v) = %v, want ErrSudoBlocked", tc.command, tc.argv, err)
			}
		})
	}

	allowed := []struct {
		name    string
		command string
		argv    []string
	}{
		{name: "pseudo substring", command: "echo pseudo"},
		{name: "result substring", command: "cargo test result"},
		{name: "issue substring", command: "echo issue"},
		{name: "git status", command: "git status"},
		{name: "echo sudo as argument", command: "echo sudo"},
		{name: "redirection before benign command", command: "</dev/null 2>/dev/null echo ok"},
		{name: "argv git status", argv: []string{"git", "status"}},
		{name: "argv cargo result", argv: []string{"cargo", "test", "result"}},
		{name: "argv grep pseudo", argv: []string{"grep", "pseudo", "README.md"}},
		{name: "argv git commit message mentioning administrator privileges", argv: []string{"git", "commit", "-m", "mentions with administrator privileges"}},
		{name: "argv echo mentioning administrator privileges", argv: []string{"echo", "mentions with administrator privileges"}},
	}

	for _, tc := range allowed {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			if err := CheckSudoBlocked(tc.command, tc.argv); err != nil {
				t.Fatalf("CheckSudoBlocked(%q, %v) unexpectedly failed: %v", tc.command, tc.argv, err)
			}
		})
	}
}

func TestManagerBlockSudoAppliesToBothWorkspaceAndHostJobs(t *testing.T) {
	mgr, _, _, _ := newTestManager(t, 20, 7)
	ctx := context.Background()

	// Default is blocked; explicit SetBlockSudo(true) also blocks both Start and StartHostJob.
	if _, err := mgr.Start(ctx, protocol.JobStartRequest{
		WorkspaceID: "ws1",
		Command:     "sudo ls",
		WaitMs:      1000,
	}); !errors.Is(err, ErrSudoBlocked) {
		t.Fatalf("Manager.Start default sudo err = %v, want ErrSudoBlocked", err)
	}

	if _, err := mgr.StartHostJob(ctx, HostJobRequest{
		Command: "sudo ls",
		WaitMs:  1000,
	}); !errors.Is(err, ErrSudoBlocked) {
		t.Fatalf("Manager.StartHostJob default sudo err = %v, want ErrSudoBlocked", err)
	}

	mgr.SetBlockSudo(true)
	if _, err := mgr.Start(ctx, protocol.JobStartRequest{
		WorkspaceID: "ws1",
		Argv:        []string{"env", "FOO=1", "sudo", "id"},
		WaitMs:      1000,
	}); !errors.Is(err, ErrSudoBlocked) {
		t.Fatalf("Manager.Start(SetBlockSudo=true) err = %v, want ErrSudoBlocked", err)
	}
	if _, err := mgr.StartHostJob(ctx, HostJobRequest{
		Argv:   []string{"/usr/bin/sudo", "id"},
		WaitMs: 1000,
	}); !errors.Is(err, ErrSudoBlocked) {
		t.Fatalf("Manager.StartHostJob(SetBlockSudo=true) err = %v, want ErrSudoBlocked", err)
	}

	// Create a harmless local stub named "sudo" in tempDir so SetBlockSudo(false) can execute cleanly on all OSes.
	binDir := t.TempDir()
	if runtime.GOOS == "windows" {
		stub := filepath.Join(binDir, "sudo.cmd")
		if err := os.WriteFile(stub, []byte("@echo off\r\necho sudo-stub-ran\r\n"), 0o644); err != nil {
			t.Fatalf("write sudo.cmd: %v", err)
		}
	} else {
		stub := filepath.Join(binDir, "sudo")
		if err := os.WriteFile(stub, []byte("#!/bin/sh\necho sudo-stub-ran\n"), 0o755); err != nil {
			t.Fatalf("write sudo script: %v", err)
		}
	}

	store := NewEnvStore(nil, nil)
	store.SetForTest([]string{"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH")})
	mgr.SetEnvStore(store)
	mgr.SetBlockSudo(false)

	wsInfo, err := mgr.Start(ctx, protocol.JobStartRequest{
		WorkspaceID: "ws1",
		Command:     "sudo echo-ignored",
		WaitMs:      5000,
	})
	if err != nil {
		t.Fatalf("Manager.Start(SetBlockSudo=false) error = %v", err)
	}
	if wsInfo.Status != protocol.JobSucceeded || !strings.Contains(wsInfo.Output, "sudo-stub-ran") {
		t.Fatalf("Manager.Start(SetBlockSudo=false) = %+v", wsInfo)
	}

	hostInfo, err := mgr.StartHostJob(ctx, HostJobRequest{
		Cwd:     binDir,
		Command: "sudo echo-ignored",
		WaitMs:  5000,
	})
	if err != nil {
		t.Fatalf("Manager.StartHostJob(SetBlockSudo=false) error = %v", err)
	}
	if hostInfo.Status != protocol.JobSucceeded || !strings.Contains(hostInfo.Output, "sudo-stub-ran") {
		t.Fatalf("Manager.StartHostJob(SetBlockSudo=false) = %+v", hostInfo)
	}
}

func TestEnvStoreRefreshUpdatesJobsAndOnSuccessCallback(t *testing.T) {
	mgr, _, _, _ := newTestManager(t, 20, 7)
	store := NewEnvStore([]string{"/initial/extra/bin"}, map[string]string{
		"ENVSTORE_MARKER": "before-refresh",
	})
	mgr.SetEnvStore(store)

	if len(store.Snapshot()) == 0 {
		t.Fatalf("expected non-empty EnvStore snapshot")
	}

	// Simulate an environment change picked up on Refresh().
	t.Setenv("ENVSTORE_DYNAMIC_VAR", "after-refresh")
	refreshed := store.Refresh()
	if envSliceToMap(refreshed)["ENVSTORE_DYNAMIC_VAR"] != "after-refresh" {
		t.Fatalf("Refresh() did not pick up ENVSTORE_DYNAMIC_VAR")
	}

	var mu sync.Mutex
	onSuccessCount := 0
	observedDynamicInsideOnSuccess := false

	ctx := context.Background()
	printEnvCmd := "printenv ENVSTORE_DYNAMIC_VAR NONINTERACTIVE CI HOMEBREW_NO_AUTO_UPDATE GIT_TERMINAL_PROMPT"
	if runtime.GOOS == "windows" {
		printEnvCmd = "echo ENVSTORE_DYNAMIC_VAR=%ENVSTORE_DYNAMIC_VAR% & echo NONINTERACTIVE=%NONINTERACTIVE% & echo CI=%CI% & echo HOMEBREW_NO_AUTO_UPDATE=%HOMEBREW_NO_AUTO_UPDATE% & echo GIT_TERMINAL_PROMPT=%GIT_TERMINAL_PROMPT%"
	}

	info, err := mgr.StartHostJob(ctx, HostJobRequest{
		LockKey:        "__host_install__",
		Exclusive:      true,
		Cwd:            t.TempDir(),
		Command:        printEnvCmd,
		WaitMs:         5000,
		NonInteractive: true,
		OnSuccess: func() {
			mu.Lock()
			defer mu.Unlock()
			onSuccessCount++
			t.Setenv("ENVSTORE_POST_INSTALL", "installed-tool-ready")
			snap := envSliceToMap(store.Refresh())
			observedDynamicInsideOnSuccess = snap["ENVSTORE_POST_INSTALL"] == "installed-tool-ready"
		},
	})
	if err != nil {
		t.Fatalf("StartHostJob success case error = %v", err)
	}
	if info.Status != protocol.JobSucceeded || info.ExitCode == nil || *info.ExitCode != 0 {
		t.Fatalf("unexpected job status: %+v", info)
	}
	for _, want := range []string{"after-refresh", "1", "0"} {
		if !strings.Contains(info.Output, want) {
			t.Fatalf("Output missing %q:\n%s", want, info.Output)
		}
	}
	if runtime.GOOS == "windows" {
		for _, wantLine := range []string{
			"ENVSTORE_DYNAMIC_VAR=after-refresh",
			"NONINTERACTIVE=1",
			"CI=1",
			"HOMEBREW_NO_AUTO_UPDATE=1",
			"GIT_TERMINAL_PROMPT=0",
		} {
			if !strings.Contains(info.Output, wantLine) {
				t.Fatalf("Output missing %q:\n%s", wantLine, info.Output)
			}
		}
	} else {
		// Verify exact NonInteractive values via lines on Unix too.
		lines := strings.Split(strings.TrimSpace(info.Output), "\n")
		if len(lines) != 5 || lines[0] != "after-refresh" || lines[1] != "1" || lines[2] != "1" || lines[3] != "1" || lines[4] != "0" {
			t.Fatalf("unexpected env lines on unix: %q", info.Output)
		}
	}

	mu.Lock()
	countAfterSuccess := onSuccessCount
	refreshedOnSuccess := observedDynamicInsideOnSuccess
	mu.Unlock()
	if countAfterSuccess != 1 || !refreshedOnSuccess {
		t.Fatalf("expected OnSuccess to run synchronously before wait returned (count=%d, refreshed=%v)", countAfterSuccess, refreshedOnSuccess)
	}

	// Subsequent job immediately sees ENVSTORE_POST_INSTALL refreshed by OnSuccess.
	var nextCmd string
	if runtime.GOOS == "windows" {
		nextCmd = "echo POST=%ENVSTORE_POST_INSTALL%"
	} else {
		nextCmd = "printf 'POST=%s\\n' \"$ENVSTORE_POST_INSTALL\""
	}
	nextInfo, err := mgr.StartHostJob(ctx, HostJobRequest{
		Command: nextCmd,
		WaitMs:  5000,
	})
	if err != nil {
		t.Fatalf("subsequent StartHostJob error = %v", err)
	}
	if !strings.Contains(nextInfo.Output, "POST=installed-tool-ready") {
		t.Fatalf("subsequent job did not see refreshed EnvStore, output=%q", nextInfo.Output)
	}

	// Non-zero exit must NOT fire OnSuccess.
	failOnSuccessCalled := false
	failCmd := "exit 7"
	if runtime.GOOS == "windows" {
		failCmd = "exit /b 7"
	}
	failInfo, err := mgr.StartHostJob(ctx, HostJobRequest{
		Command: failCmd,
		WaitMs:  5000,
		OnSuccess: func() {
			failOnSuccessCalled = true
		},
	})
	if err != nil {
		t.Fatalf("StartHostJob failure case error = %v", err)
	}
	if failInfo.Status != protocol.JobFailed || failInfo.ExitCode == nil || *failInfo.ExitCode != 7 {
		t.Fatalf("expected failed exit code 7, got %+v", failInfo)
	}
	if failOnSuccessCalled {
		t.Fatalf("OnSuccess must not fire on non-zero exit code")
	}

	// Exclusive synthetic lock key ("__host_install__") rejects concurrent exclusive host jobs with ErrWorkspaceBusy.
	slowArgs := []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "sleep", "500"}
	slowInfo, err := mgr.StartHostJob(ctx, HostJobRequest{
		LockKey:   "__host_install__",
		Exclusive: true,
		Argv:      slowArgs,
		Env:       map[string]string{"GO_WANT_HELPER_PROCESS": "1"},
		WaitMs:    10,
	})
	if err != nil {
		t.Fatalf("StartHostJob slow exclusive error = %v", err)
	}
	defer func() {
		_, _ = mgr.Cancel(slowInfo.JobID)
	}()

	_, err = mgr.StartHostJob(ctx, HostJobRequest{
		LockKey:   "__host_install__",
		Exclusive: true,
		Command:   fmt.Sprintf("echo should-conflict-%d", time.Now().UnixNano()),
		WaitMs:    100,
	})
	if !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("concurrent exclusive __host_install__ err = %v, want ErrWorkspaceBusy", err)
	}
}

func TestStartHostJobSlotAndQueuePolicy(t *testing.T) {
	mgr, _, _, _ := newTestManager(t, 20, 7)
	mgr.SetQueueConfig(1, 5, 60)
	ctx := context.Background()

	// Invalid queue_policy is rejected on StartHostJob before touching locks/queue.
	if _, err := mgr.StartHostJob(ctx, HostJobRequest{
		LockKey:     "__host_install__",
		Exclusive:   true,
		UsesSlot:    true,
		QueuePolicy: "invalid_mode",
		Command:     "echo nope",
	}); !errors.Is(err, ErrInvalidQueuePolicy) {
		t.Fatalf("StartHostJob invalid QueuePolicy err = %v, want ErrInvalidQueuePolicy", err)
	}

	// Host job with UsesSlot=true occupies the slot; QueuePolicy="wait" queues behind same LockKey.
	slowArgs := []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "slow", "200"}
	first, err := mgr.StartHostJob(ctx, HostJobRequest{
		LockKey:   "__host_install__",
		Exclusive: true,
		UsesSlot:  true,
		Argv:      slowArgs,
		Env:       map[string]string{"GO_WANT_HELPER_PROCESS": "1"},
		WaitMs:    15,
	})
	if err != nil || first.Status != protocol.JobRunning {
		t.Fatalf("first StartHostJob = %+v err=%v", first, err)
	}

	second, err := mgr.StartHostJob(ctx, HostJobRequest{
		LockKey:     "__host_install__",
		Exclusive:   true,
		UsesSlot:    true,
		QueuePolicy: "wait",
		Argv:        []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "fast", "second-host-ok"},
		Env:         map[string]string{"GO_WANT_HELPER_PROCESS": "1"},
		WaitMs:      0,
	})
	if err != nil || second.Status != protocol.JobQueued || second.QueuePosition != 1 {
		t.Fatalf("second StartHostJob wait = %+v err=%v", second, err)
	}

	logs, content := readLogsUntilEOF(t, mgr, second.JobID)
	if logs.Status != protocol.JobSucceeded || !strings.Contains(content, "second-host-ok") {
		t.Fatalf("second StartHostJob logs = %+v content=%q", logs, content)
	}
}
