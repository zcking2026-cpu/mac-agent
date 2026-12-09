package desktop

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

type recordedCall struct {
	name     string
	args     []string
	extraEnv map[string]string
	stdin    string
	hasStdin bool
}

type mockRunner struct {
	mu      sync.Mutex
	calls   []recordedCall
	handler func(call recordedCall) (stdout, stderr []byte, err error)
}

func (m *mockRunner) Calls() []recordedCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedCall, len(m.calls))
	copy(out, m.calls)
	return out
}

func (m *mockRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return m.RunWithStdin(ctx, nil, nil, name, args...)
}

func (m *mockRunner) RunWithStdin(ctx context.Context, stdin io.Reader, extraEnv map[string]string, name string, args ...string) ([]byte, []byte, error) {
	var stdinText string
	hasStdin := stdin != nil
	if stdin != nil {
		b, err := io.ReadAll(stdin)
		if err != nil {
			return nil, nil, err
		}
		stdinText = string(b)
	}
	var envCopy map[string]string
	if len(extraEnv) > 0 {
		envCopy = make(map[string]string, len(extraEnv))
		for k, v := range extraEnv {
			envCopy[k] = v
		}
	}
	argsCopy := make([]string, len(args))
	copy(argsCopy, args)
	call := recordedCall{
		name:     name,
		args:     argsCopy,
		extraEnv: envCopy,
		stdin:    stdinText,
		hasStdin: hasStdin,
	}
	m.mu.Lock()
	m.calls = append(m.calls, call)
	handler := m.handler
	m.mu.Unlock()
	if handler != nil {
		return handler(call)
	}
	return nil, nil, nil
}

func floatPtr(v float64) *float64 {
	return &v
}

func TestEmbeddedSwiftHelperNonEmptyAndStableHash(t *testing.T) {
	srcBytes := EmbeddedHelperSource()
	if len(srcBytes) == 0 {
		t.Fatal("EmbeddedHelperSource() returned empty slice")
	}

	// Ensure caller gets a defensive copy.
	origFirst := srcBytes[0]
	srcBytes[0] ^= 0xff
	if EmbeddedHelperSource()[0] != origFirst {
		t.Fatal("EmbeddedHelperSource() exposed mutable internal slice")
	}

	src := string(EmbeddedHelperSource())
	requiredTokens := []string{
		"CGSessionCopyCurrentDictionary",
		"AXIsProcessTrusted",
		"CGPreflightScreenCaptureAccess",
		"CGWindowListCopyWindowInfo",
		"AXUIElementCreateApplication",
		"CGEvent",
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(src, tok) {
			t.Errorf("embedded Swift helper missing required symbol %q", tok)
		}
	}
	if strings.Contains(src, "\r\n") {
		t.Error("embedded Swift helper must use LF line endings, found CRLF")
	}

	hash1 := EmbeddedHelperSHA256()
	hash2 := EmbeddedHelperSHA256()
	if hash1 != hash2 {
		t.Fatalf("EmbeddedHelperSHA256() unstable: %q != %q", hash1, hash2)
	}
	if len(hash1) != 64 {
		t.Fatalf("EmbeddedHelperSHA256() len = %d, want 64 hex chars", len(hash1))
	}
	if _, err := hex.DecodeString(hash1); err != nil {
		t.Fatalf("EmbeddedHelperSHA256() %q is not valid hex: %v", hash1, err)
	}
}

func TestHelperBuildCachesAtStablePathWithSHA256Sidecar(t *testing.T) {
	stateDir := t.TempDir()
	wantHelperPath := filepath.Join(stateDir, "bin", "mac-agent-gui-helper")
	wantSidecarPath := wantHelperPath + ".sha256"

	swiftcCalls := 0
	helperCalls := 0
	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if call.name == "swiftc" {
				swiftcCalls++
				if len(call.args) != 4 || call.args[0] != "-O" || call.args[1] != "-o" {
					t.Fatalf("unexpected swiftc args: %v", call.args)
				}
				tmpBin := call.args[2]
				tmpSwift := call.args[3]
				if !strings.HasSuffix(tmpSwift, ".swift") {
					t.Errorf("temp swift path %q does not end with .swift", tmpSwift)
				}
				gotSrc, err := os.ReadFile(tmpSwift)
				if err != nil {
					t.Fatalf("read temp swift source %q: %v", tmpSwift, err)
				}
				if string(gotSrc) != string(EmbeddedHelperSource()) {
					t.Error("temp swift source does not match EmbeddedHelperSource()")
				}
				if err := os.WriteFile(tmpBin, []byte("compiled-helper-stub"), 0o755); err != nil {
					t.Fatalf("write stub compiled binary: %v", err)
				}
				return nil, nil, nil
			}
			if call.name == wantHelperPath {
				helperCalls++
				if !reflect.DeepEqual(call.args, []string{"status"}) {
					t.Fatalf("unexpected helper args: %v", call.args)
				}
				return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
			}
			t.Fatalf("unexpected command %q %v", call.name, call.args)
			return nil, nil, nil
		},
	}

	drv := NewExecDriver(stateDir, "~/.local/bin/mac-agentd", runner)
	drv.buildHelperOnAnyOS = true

	// First call: compiles via swiftc and writes binary + sha256 sidecar.
	st, err := drv.Status(context.Background())
	if err != nil {
		t.Fatalf("first Status() failed: %v", err)
	}
	if st.ResponsibleBinary != "~/.local/bin/mac-agentd" || !st.AccessibilityGranted || !st.ScreenRecordingGranted || st.ScreenLocked {
		t.Fatalf("unexpected status: %#v", st)
	}
	if swiftcCalls != 1 || helperCalls != 1 {
		t.Fatalf("after first call: swiftcCalls=%d helperCalls=%d, want 1 and 1", swiftcCalls, helperCalls)
	}
	if _, err := os.Stat(wantHelperPath); err != nil {
		t.Fatalf("expected stable helper binary at %q: %v", wantHelperPath, err)
	}
	sidecarBytes, err := os.ReadFile(wantSidecarPath)
	if err != nil {
		t.Fatalf("expected sha256 sidecar at %q: %v", wantSidecarPath, err)
	}
	if strings.TrimSpace(string(sidecarBytes)) != EmbeddedHelperSHA256() {
		t.Fatalf("sidecar hash = %q, want %q", strings.TrimSpace(string(sidecarBytes)), EmbeddedHelperSHA256())
	}

	// Verify temp files in <stateDir>/bin were cleaned up.
	entries, err := os.ReadDir(filepath.Join(stateDir, "bin"))
	if err != nil {
		t.Fatalf("readdir bin: %v", err)
	}
	if len(entries) != 2 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected exactly 2 files in bin dir (binary + .sha256), got %v", names)
	}

	// Second call: cache hit -> skips swiftc completely.
	if _, err := drv.Status(context.Background()); err != nil {
		t.Fatalf("second Status() failed: %v", err)
	}
	if swiftcCalls != 1 || helperCalls != 2 {
		t.Fatalf("after second call: swiftcCalls=%d helperCalls=%d, want 1 and 2", swiftcCalls, helperCalls)
	}

	// Mismatched sidecar hash -> triggers recompile.
	if err := os.WriteFile(wantSidecarPath, []byte("0000000000000000000000000000000000000000000000000000000000000000\n"), 0o644); err != nil {
		t.Fatalf("corrupt sidecar: %v", err)
	}
	if _, err := drv.Status(context.Background()); err != nil {
		t.Fatalf("third Status() failed: %v", err)
	}
	if swiftcCalls != 2 || helperCalls != 3 {
		t.Fatalf("after mismatch: swiftcCalls=%d helperCalls=%d, want 2 and 3", swiftcCalls, helperCalls)
	}
	sidecarBytes, err = os.ReadFile(wantSidecarPath)
	if err != nil {
		t.Fatalf("re-read sidecar: %v", err)
	}
	if strings.TrimSpace(string(sidecarBytes)) != EmbeddedHelperSHA256() {
		t.Fatalf("sidecar hash after recompile = %q, want %q", strings.TrimSpace(string(sidecarBytes)), EmbeddedHelperSHA256())
	}

	// Concurrent first-time compiles are serialized by compileMu and invoke swiftc only once.
	concDir := t.TempDir()
	concHelper := filepath.Join(concDir, "bin", "mac-agent-gui-helper")
	var concSwiftc atomic.Int32
	concRunner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if call.name == "swiftc" {
				concSwiftc.Add(1)
				if err := os.WriteFile(call.args[2], []byte("compiled"), 0o755); err != nil {
					return nil, nil, err
				}
				return nil, nil, nil
			}
			if call.name == concHelper {
				return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
			}
			return nil, nil, errors.New("unexpected command")
		},
	}
	concDrv := NewExecDriver(concDir, "", concRunner)
	concDrv.buildHelperOnAnyOS = true

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := concDrv.Status(context.Background())
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Status() failed: %v", err)
		}
	}
	if got := concSwiftc.Load(); got != 1 {
		t.Fatalf("concurrent swiftc invocations = %d, want 1", got)
	}
	if gotCalls := len(concRunner.Calls()); gotCalls != 9 {
		t.Fatalf("concurrent runner calls = %d, want 9 (1 swiftc + 8 helper status)", gotCalls)
	}
}

func TestDesktopGuardsRejectScreenLockedAndMissingTCC(t *testing.T) {
	const stubHelper = "/stub/bin/mac-agent-gui-helper"
	const responsible = "~/.local/bin/mac-agentd"

	t.Run("screen_locked rejects Screenshot, UITree, and Control", func(t *testing.T) {
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name == stubHelper && reflect.DeepEqual(call.args, []string{"status"}) {
					return []byte(`{"screen_locked":true,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
				}
				t.Fatalf("unexpected command invoked when screen is locked: %q %v", call.name, call.args)
				return nil, nil, nil
			},
		}
		drv := NewExecDriver(t.TempDir(), responsible, runner)
		drv.helperPath = stubHelper

		if _, err := drv.Screenshot(context.Background(), 0, 0); !errors.Is(err, ErrScreenLocked) {
			t.Fatalf("Screenshot err = %v, want ErrScreenLocked", err)
		}
		if _, err := drv.UITree(context.Background(), protocol.DesktopUITreeRequest{PID: 100}); !errors.Is(err, ErrScreenLocked) {
			t.Fatalf("UITree err = %v, want ErrScreenLocked", err)
		}
		if _, err := drv.Control(context.Background(), protocol.DesktopControlRequest{Action: "click", X: floatPtr(10), Y: floatPtr(20)}); !errors.Is(err, ErrScreenLocked) {
			t.Fatalf("Control(click) err = %v, want ErrScreenLocked", err)
		}
		if _, err := drv.Control(context.Background(), protocol.DesktopControlRequest{Action: "activate", BundleID: "com.example.App"}); !errors.Is(err, ErrScreenLocked) {
			t.Fatalf("Control(activate) err = %v, want ErrScreenLocked", err)
		}
		if got := len(runner.Calls()); got != 4 {
			t.Fatalf("expected exactly 4 status calls and 0 capture/input calls, got %d", got)
		}
	})

	t.Run("missing screen_recording rejects Screenshot with TCCDeniedError", func(t *testing.T) {
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name == stubHelper && reflect.DeepEqual(call.args, []string{"status"}) {
					return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":false}`), nil, nil
				}
				t.Fatalf("unexpected command when screen_recording is missing: %q %v", call.name, call.args)
				return nil, nil, nil
			},
		}
		drv := NewExecDriver(t.TempDir(), responsible, runner)
		drv.helperPath = stubHelper

		_, err := drv.Screenshot(context.Background(), 0, 0)
		if !errors.Is(err, ErrTCCDenied) {
			t.Fatalf("Screenshot err = %v, want ErrTCCDenied", err)
		}
		var tccErr *TCCDeniedError
		if !errors.As(err, &tccErr) {
			t.Fatalf("expected *TCCDeniedError, got %T", err)
		}
		if tccErr.Permission != "screen_recording" {
			t.Errorf("Permission = %q, want %q", tccErr.Permission, "screen_recording")
		}
		if tccErr.ResponsibleBinary != responsible {
			t.Errorf("ResponsibleBinary = %q, want %q", tccErr.ResponsibleBinary, responsible)
		}
		if !strings.Contains(tccErr.Instructions, responsible) || !strings.Contains(tccErr.Error(), responsible) {
			t.Errorf("expected instructions/error to name %q, got instructions=%q err=%q", responsible, tccErr.Instructions, tccErr.Error())
		}
		if !strings.Contains(tccErr.Instructions, "Screen Recording") {
			t.Errorf("expected instructions to mention Screen Recording, got %q", tccErr.Instructions)
		}
	})

	t.Run("missing accessibility rejects UITree and input Control actions", func(t *testing.T) {
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name == stubHelper && reflect.DeepEqual(call.args, []string{"status"}) {
					return []byte(`{"screen_locked":false,"accessibility_granted":false,"screen_recording_granted":true}`), nil, nil
				}
				if call.name == stubHelper && reflect.DeepEqual(call.args, []string{"app"}) {
					return []byte(`{"action":"activate","ok":true}`), nil, nil
				}
				t.Fatalf("unexpected command when accessibility is missing: %q %v", call.name, call.args)
				return nil, nil, nil
			},
		}
		drv := NewExecDriver(t.TempDir(), responsible, runner)
		drv.helperPath = stubHelper

		assertAXDenied := func(err error, op string) {
			t.Helper()
			if !errors.Is(err, ErrTCCDenied) {
				t.Fatalf("%s err = %v, want ErrTCCDenied", op, err)
			}
			var tccErr *TCCDeniedError
			if !errors.As(err, &tccErr) {
				t.Fatalf("%s expected *TCCDeniedError, got %T", op, err)
			}
			if tccErr.Permission != "accessibility" {
				t.Errorf("%s Permission = %q, want %q", op, tccErr.Permission, "accessibility")
			}
			if tccErr.ResponsibleBinary != responsible {
				t.Errorf("%s ResponsibleBinary = %q, want %q", op, tccErr.ResponsibleBinary, responsible)
			}
			if !strings.Contains(tccErr.Instructions, responsible) || !strings.Contains(tccErr.Instructions, "Accessibility") {
				t.Errorf("%s unexpected Instructions = %q", op, tccErr.Instructions)
			}
		}

		_, err := drv.UITree(context.Background(), protocol.DesktopUITreeRequest{PID: 42})
		assertAXDenied(err, "UITree")

		inputReqs := []protocol.DesktopControlRequest{
			{Action: "click", X: floatPtr(10), Y: floatPtr(20)},
			{Action: "double_click", X: floatPtr(10), Y: floatPtr(20)},
			{Action: "right_click", X: floatPtr(10), Y: floatPtr(20)},
			{Action: "move", X: floatPtr(10), Y: floatPtr(20)},
			{Action: "drag", X: floatPtr(10), Y: floatPtr(20), ToX: floatPtr(30), ToY: floatPtr(40)},
			{Action: "scroll", DeltaY: -120},
			{Action: "type", Text: "hello"},
			{Action: "hotkey", Keys: []string{"cmd", "r"}},
		}
		for _, req := range inputReqs {
			_, err := drv.Control(context.Background(), req)
			assertAXDenied(err, "Control("+req.Action+")")
		}

		// App lifecycle control does not require Accessibility TCC.
		resp, err := drv.Control(context.Background(), protocol.DesktopControlRequest{
			Action:   "activate",
			BundleID: "com.example.App",
		})
		if err != nil {
			t.Fatalf("Control(activate) without accessibility failed: %v", err)
		}
		if !resp.OK || resp.Action != "activate" {
			t.Fatalf("unexpected activate response: %#v", resp)
		}
	})
}

func TestDesktopWindowsScreenshotUITreeAndControlActions(t *testing.T) {
	const stubHelper = "/stub/bin/mac-agent-gui-helper"

	t.Run("windows filtering by app_name and bundle_id", func(t *testing.T) {
		sampleWindows := []protocol.DesktopWindow{
			{WindowID: 10, PID: 100, AppName: "Finder", BundleID: "com.apple.finder", Title: "Desktop", Bounds: protocol.DesktopBounds{X: 0, Y: 0, Width: 1440, Height: 900}, Layer: 0, IsOnScreen: true},
			{WindowID: 20, PID: 200, AppName: "TauriDemo", BundleID: "com.example.TauriDemo", Title: "Dashboard", Bounds: protocol.DesktopBounds{X: 100, Y: 100, Width: 800, Height: 600}, Layer: 0, IsOnScreen: true},
			{WindowID: 30, PID: 300, AppName: "Safari", BundleID: "com.apple.Safari", Title: "Docs", Bounds: protocol.DesktopBounds{X: 200, Y: 120, Width: 1024, Height: 768}, Layer: 0, IsOnScreen: true},
		}
		raw, _ := json.Marshal(sampleWindows)

		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name == stubHelper && reflect.DeepEqual(call.args, []string{"windows"}) {
					return raw, nil, nil
				}
				t.Fatalf("unexpected call: %q %v", call.name, call.args)
				return nil, nil, nil
			},
		}
		drv := NewExecDriver(t.TempDir(), "", runner)
		drv.helperPath = stubHelper

		all, err := drv.Windows(context.Background(), "", "")
		if err != nil || len(all) != 3 {
			t.Fatalf("Windows(all) = (%d, %v), want 3", len(all), err)
		}

		byApp, err := drv.Windows(context.Background(), "tauridemo", "")
		if err != nil || len(byApp) != 1 || byApp[0].WindowID != 20 {
			t.Fatalf("Windows(app_name) = (%#v, %v), want WindowID 20", byApp, err)
		}

		byBundle, err := drv.Windows(context.Background(), "", "COM.APPLE.SAFARI")
		if err != nil || len(byBundle) != 1 || byBundle[0].WindowID != 30 {
			t.Fatalf("Windows(bundle_id) = (%#v, %v), want WindowID 30", byBundle, err)
		}
	})

	t.Run("screenshot full display, window_id, display, and temp cleanup", func(t *testing.T) {
		pngStub := []byte("\x89PNG\r\n\x1a\nstub-png-payload")
		var capturedPaths []string
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name == stubHelper && reflect.DeepEqual(call.args, []string{"status"}) {
					return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
				}
				if call.name == "screencapture" {
					outPath := call.args[len(call.args)-1]
					capturedPaths = append(capturedPaths, outPath)
					if err := os.WriteFile(outPath, pngStub, 0o600); err != nil {
						t.Fatalf("write stub png: %v", err)
					}
					return nil, nil, nil
				}
				t.Fatalf("unexpected call: %q %v", call.name, call.args)
				return nil, nil, nil
			},
		}
		drv := NewExecDriver(t.TempDir(), "", runner)
		drv.helperPath = stubHelper

		got, err := drv.Screenshot(context.Background(), 0, 0)
		if err != nil || !reflect.DeepEqual(got, pngStub) {
			t.Fatalf("full screenshot = (%q, %v), want %q", got, err, pngStub)
		}
		if gotArgs := runner.Calls()[1].args; len(gotArgs) != 4 || gotArgs[0] != "-x" || gotArgs[1] != "-t" || gotArgs[2] != "png" {
			t.Fatalf("full screenshot args = %v", gotArgs)
		}

		gotWin, err := drv.Screenshot(context.Background(), 42, 0)
		if err != nil || !reflect.DeepEqual(gotWin, pngStub) {
			t.Fatalf("window screenshot = (%q, %v)", gotWin, err)
		}
		if gotArgs := runner.Calls()[3].args; len(gotArgs) != 6 || !reflect.DeepEqual(gotArgs[:5], []string{"-x", "-t", "png", "-l", "42"}) {
			t.Fatalf("window screenshot args = %v", gotArgs)
		}

		gotDisp, err := drv.Screenshot(context.Background(), 0, 2)
		if err != nil || !reflect.DeepEqual(gotDisp, pngStub) {
			t.Fatalf("display screenshot = (%q, %v)", gotDisp, err)
		}
		if gotArgs := runner.Calls()[5].args; len(gotArgs) != 6 || !reflect.DeepEqual(gotArgs[:5], []string{"-x", "-t", "png", "-D", "2"}) {
			t.Fatalf("display screenshot args = %v", gotArgs)
		}

		for _, p := range capturedPaths {
			if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
				t.Errorf("temp PNG %q was not removed after Screenshot", p)
			}
		}

		// Validation rejections should not invoke runner.
		prevCalls := len(runner.Calls())
		if _, err := drv.Screenshot(context.Background(), -1, 0); err == nil {
			t.Error("expected error for negative window_id")
		}
		if _, err := drv.Screenshot(context.Background(), 0, -1); err == nil {
			t.Error("expected error for negative display")
		}
		if _, err := drv.Screenshot(context.Background(), 10, 1); err == nil {
			t.Error("expected error when both window_id and display are set")
		}
		if got := len(runner.Calls()); got != prevCalls {
			t.Errorf("expected 0 runner calls on invalid Screenshot args, got %d", got-prevCalls)
		}

		// Closed/stale CGWindowID maps screencapture stderr to ErrWindowNotFound; display errors stay generic.
		staleRunner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name == stubHelper && reflect.DeepEqual(call.args, []string{"status"}) {
					return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
				}
				if call.name == "screencapture" {
					return nil, []byte("could not create image from window\n"), errors.New("exit status 1")
				}
				t.Fatalf("unexpected call: %q %v", call.name, call.args)
				return nil, nil, nil
			},
		}
		staleDrv := NewExecDriver(t.TempDir(), "~/.local/bin/mac-agentd", staleRunner)
		staleDrv.helperPath = stubHelper
		if _, err := staleDrv.Screenshot(context.Background(), 5575, 0); !errors.Is(err, ErrWindowNotFound) {
			t.Fatalf("stale window Screenshot err = %v, want ErrWindowNotFound", err)
		}
		if _, err := staleDrv.Screenshot(context.Background(), 0, 1); err == nil || errors.Is(err, ErrWindowNotFound) {
			t.Fatalf("display Screenshot err = %v, want non-ErrWindowNotFound error", err)
		}
	})

	t.Run("ui_tree clamping and pid resolution via windows", func(t *testing.T) {
		var seenReqs []protocol.DesktopUITreeRequest
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name != stubHelper {
					t.Fatalf("unexpected binary %q", call.name)
				}
				switch call.args[0] {
				case "status":
					return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
				case "windows":
					return []byte(`[{"window_id":77,"pid":888,"app_name":"TauriDemo","bundle_id":"com.example.TauriDemo","title":"Main","bounds":{"x":0,"y":0,"width":800,"height":600},"layer":0,"is_on_screen":true}]`), nil, nil
				case "ui-tree":
					if !call.hasStdin {
						t.Fatal("ui-tree expected stdin JSON payload")
					}
					var req protocol.DesktopUITreeRequest
					if err := json.Unmarshal([]byte(call.stdin), &req); err != nil {
						t.Fatalf("unmarshal ui-tree stdin: %v", err)
					}
					seenReqs = append(seenReqs, req)
					resp, _ := json.Marshal(protocol.DesktopUITreeResponse{
						PID:       req.PID,
						AppName:   "TauriDemo",
						BundleID:  "com.example.TauriDemo",
						NodeCount: 1,
						Root:      &protocol.DesktopUINode{Role: "AXApplication", Title: "TauriDemo", Enabled: true},
					})
					return resp, nil, nil
				default:
					t.Fatalf("unexpected helper subcommand %v", call.args)
					return nil, nil, nil
				}
			},
		}
		drv := NewExecDriver(t.TempDir(), "", runner)
		drv.helperPath = stubHelper

		// Default depth (6) and nodes (200) with explicit PID.
		resp1, err := drv.UITree(context.Background(), protocol.DesktopUITreeRequest{PID: 555})
		if err != nil || resp1.PID != 555 {
			t.Fatalf("UITree(PID) = (%#v, %v)", resp1, err)
		}
		if seenReqs[0].MaxDepth != 6 || seenReqs[0].MaxNodes != 200 {
			t.Errorf("default clamping = (%d, %d), want (6, 200)", seenReqs[0].MaxDepth, seenReqs[0].MaxNodes)
		}

		// Upper bound clamping (12, 500) + PID lookup via Windows by bundle_id.
		resp2, err := drv.UITree(context.Background(), protocol.DesktopUITreeRequest{
			BundleID: "com.example.TauriDemo",
			MaxDepth: 99,
			MaxNodes: 9999,
		})
		if err != nil || resp2.PID != 888 {
			t.Fatalf("UITree(BundleID) = (%#v, %v)", resp2, err)
		}
		if seenReqs[1].PID != 888 || seenReqs[1].MaxDepth != 12 || seenReqs[1].MaxNodes != 500 {
			t.Errorf("upper clamping / pid resolution = %#v", seenReqs[1])
		}

		// Validation rejections.
		if _, err := drv.UITree(context.Background(), protocol.DesktopUITreeRequest{}); err == nil {
			t.Error("expected error when pid, bundle_id, and app_name are all empty")
		}
		if _, err := drv.UITree(context.Background(), protocol.DesktopUITreeRequest{PID: -5}); err == nil {
			t.Error("expected error for negative pid")
		}
		if overflow := int64(math.MaxInt32) + 1; int64(int(overflow)) == overflow {
			prevCalls := len(runner.Calls())
			if _, err := drv.UITree(context.Background(), protocol.DesktopUITreeRequest{PID: int(overflow)}); err == nil {
				t.Error("expected error for pid > math.MaxInt32")
			}
			if len(runner.Calls()) != prevCalls {
				t.Errorf("expected 0 runner calls on pid > math.MaxInt32")
			}
		}
	})

	t.Run("control actions and validation", func(t *testing.T) {
		var seenCalls []struct {
			subcmd string
			req    protocol.DesktopControlRequest
		}
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name != stubHelper {
					t.Fatalf("unexpected binary %q", call.name)
				}
				switch call.args[0] {
				case "status":
					return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
				case "app", "input":
					if !call.hasStdin {
						t.Fatalf("%s expected stdin JSON payload", call.args[0])
					}
					var req protocol.DesktopControlRequest
					if err := json.Unmarshal([]byte(call.stdin), &req); err != nil {
						t.Fatalf("unmarshal %s stdin: %v", call.args[0], err)
					}
					seenCalls = append(seenCalls, struct {
						subcmd string
						req    protocol.DesktopControlRequest
					}{subcmd: call.args[0], req: req})
					resp, _ := json.Marshal(protocol.DesktopControlResponse{
						Action: req.Action,
						OK:     true,
					})
					return resp, nil, nil
				default:
					t.Fatalf("unexpected helper subcommand %v", call.args)
					return nil, nil, nil
				}
			},
		}
		drv := NewExecDriver(t.TempDir(), "", runner)
		drv.helperPath = stubHelper

		validReqs := []struct {
			subcmd string
			req    protocol.DesktopControlRequest
		}{
			{"app", protocol.DesktopControlRequest{Action: "activate", PID: 123}},
			{"app", protocol.DesktopControlRequest{Action: "launch", BundleID: "com.example.TauriDemo"}},
			{"app", protocol.DesktopControlRequest{Action: "quit", AppName: "TauriDemo"}},
			{"input", protocol.DesktopControlRequest{Action: "click", X: floatPtr(100), Y: floatPtr(200)}},
			{"input", protocol.DesktopControlRequest{Action: "double_click", X: floatPtr(-50), Y: floatPtr(300)}},
			{"input", protocol.DesktopControlRequest{Action: "right_click", X: floatPtr(400), Y: floatPtr(250)}},
			{"input", protocol.DesktopControlRequest{Action: "move", X: floatPtr(12.5), Y: floatPtr(34.5)}},
			{"input", protocol.DesktopControlRequest{Action: "drag", X: floatPtr(10), Y: floatPtr(10), ToX: floatPtr(200), ToY: floatPtr(300), DurationMs: 250}},
			{"input", protocol.DesktopControlRequest{Action: "scroll", X: floatPtr(150), Y: floatPtr(150), DeltaX: 10, DeltaY: -120}},
			{"input", protocol.DesktopControlRequest{Action: "type", Text: `Hello "世界" 🚀`}},
			{"input", protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"CMD", "Shift", "P"}}},
			{"input", protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"ctrl", "alt", "opt", "fn", "r"}}},
			{"input", protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"return"}}},
		}

		for _, tc := range validReqs {
			resp, err := drv.Control(context.Background(), tc.req)
			if err != nil {
				t.Fatalf("Control(%s) failed: %v", tc.req.Action, err)
			}
			if !resp.OK || resp.Action != tc.req.Action {
				t.Fatalf("Control(%s) unexpected resp: %#v", tc.req.Action, resp)
			}
		}

		if len(seenCalls) != len(validReqs) {
			t.Fatalf("seenCalls = %d, want %d", len(seenCalls), len(validReqs))
		}
		for i, tc := range validReqs {
			if seenCalls[i].subcmd != tc.subcmd {
				t.Errorf("call[%d] subcmd = %q, want %q", i, seenCalls[i].subcmd, tc.subcmd)
			}
		}
		if !reflect.DeepEqual(seenCalls[10].req.Keys, []string{"cmd", "shift", "p"}) {
			t.Errorf("normalized hotkey keys = %v, want [cmd shift p]", seenCalls[10].req.Keys)
		}

		// Invalid requests must fail without invoking the runner.
		callsBeforeInvalid := len(runner.Calls())
		invalidReqs := []struct {
			name string
			req  protocol.DesktopControlRequest
		}{
			{"empty action", protocol.DesktopControlRequest{}},
			{"unknown action", protocol.DesktopControlRequest{Action: "triple_click"}},
			{"activate missing target", protocol.DesktopControlRequest{Action: "activate"}},
			{"launch only pid", protocol.DesktopControlRequest{Action: "launch", PID: 10}},
			{"launch leading dash", protocol.DesktopControlRequest{Action: "launch", AppName: "-evil"}},
			{"quit negative pid", protocol.DesktopControlRequest{Action: "quit", PID: -1}},
			{"click missing y", protocol.DesktopControlRequest{Action: "click", X: floatPtr(10)}},
			{"click NaN", protocol.DesktopControlRequest{Action: "click", X: floatPtr(math.NaN()), Y: floatPtr(10)}},
			{"move Inf", protocol.DesktopControlRequest{Action: "move", X: floatPtr(10), Y: floatPtr(math.Inf(1))}},
			{"drag missing to_x", protocol.DesktopControlRequest{Action: "drag", X: floatPtr(1), Y: floatPtr(2), ToY: floatPtr(3)}},
			{"drag negative duration", protocol.DesktopControlRequest{Action: "drag", X: floatPtr(1), Y: floatPtr(2), ToX: floatPtr(3), ToY: floatPtr(4), DurationMs: -1}},
			{"scroll zero deltas", protocol.DesktopControlRequest{Action: "scroll"}},
			{"scroll partial x", protocol.DesktopControlRequest{Action: "scroll", X: floatPtr(10), DeltaY: -50}},
			{"scroll NaN delta", protocol.DesktopControlRequest{Action: "scroll", DeltaY: math.NaN()}},
			{"type empty text", protocol.DesktopControlRequest{Action: "type", Text: ""}},
			{"type NUL byte", protocol.DesktopControlRequest{Action: "type", Text: "a\x00b"}},
			{"hotkey empty keys", protocol.DesktopControlRequest{Action: "hotkey"}},
			{"hotkey modifier only", protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"cmd", "shift"}}},
			{"hotkey unallowlisted modifier", protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"win", "r"}}},
			{"hotkey command spelling disallowed", protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"command", "r"}}},
			{"hotkey two primary keys", protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"cmd", "a", "b"}}},
			{"hotkey unknown key", protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"cmd", "nonexistent_key"}}},
		}
		if overflow := int64(math.MaxInt32) + 1; int64(int(overflow)) == overflow {
			invalidReqs = append(invalidReqs,
				struct {
					name string
					req  protocol.DesktopControlRequest
				}{"activate pid overflow", protocol.DesktopControlRequest{Action: "activate", PID: int(overflow)}},
				struct {
					name string
					req  protocol.DesktopControlRequest
				}{"quit pid overflow", protocol.DesktopControlRequest{Action: "quit", PID: int(overflow)}},
			)
		}

		for _, tc := range invalidReqs {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := drv.Control(context.Background(), tc.req); err == nil {
					t.Fatalf("expected error for invalid control request %s", tc.name)
				}
			})
		}
		if len(runner.Calls()) != callsBeforeInvalid {
			t.Errorf("expected 0 runner calls for invalid requests, got %d", len(runner.Calls())-callsBeforeInvalid)
		}
	})

	t.Run("plain CommandRunner fallback uses --input temp file and cleans up", func(t *testing.T) {
		var tmpJSONPath string
		var seenText string
		plain := &plainOnlyRunner{
			fn: func(name string, args ...string) ([]byte, []byte, error) {
				if name != stubHelper {
					t.Fatalf("unexpected binary %q", name)
				}
				switch args[0] {
				case "status":
					return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
				case "input":
					if len(args) != 3 || args[1] != "--input" {
						t.Fatalf("expected [input --input <file>], got %v", args)
					}
					tmpJSONPath = args[2]
					raw, err := os.ReadFile(tmpJSONPath)
					if err != nil {
						t.Fatalf("read temp request json %q: %v", tmpJSONPath, err)
					}
					var req protocol.DesktopControlRequest
					if err := json.Unmarshal(raw, &req); err != nil {
						t.Fatalf("unmarshal temp json: %v", err)
					}
					seenText = req.Text
					return []byte(`{"action":"type","ok":true}`), nil, nil
				default:
					t.Fatalf("unexpected subcommand %v", args)
					return nil, nil, nil
				}
			},
		}
		drv := NewExecDriver(t.TempDir(), "", plain)
		drv.helperPath = stubHelper

		resp, err := drv.Control(context.Background(), protocol.DesktopControlRequest{
			Action: "type",
			Text:   "fallback-json",
		})
		if err != nil || !resp.OK || seenText != "fallback-json" {
			t.Fatalf("plain fallback Control = (%#v, %v, seenText=%q)", resp, err, seenText)
		}
		if tmpJSONPath == "" {
			t.Fatal("expected temp JSON path to be passed")
		}
		if _, err := os.Stat(tmpJSONPath); !os.IsNotExist(err) {
			t.Errorf("temp JSON %q was not cleaned up", tmpJSONPath)
		}
	})

	t.Run("screenshot failure cleans up temp file and ui_tree missing window errors", func(t *testing.T) {
		var shotPath string
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name == stubHelper && call.args[0] == "status" {
					return []byte(`{"screen_locked":false,"accessibility_granted":true,"screen_recording_granted":true}`), nil, nil
				}
				if call.name == stubHelper && call.args[0] == "windows" {
					return []byte(`[]`), nil, nil
				}
				if call.name == "screencapture" {
					shotPath = call.args[len(call.args)-1]
					return nil, []byte("could not create image from display"), errors.New("exit status 1")
				}
				t.Fatalf("unexpected call %q %v", call.name, call.args)
				return nil, nil, nil
			},
		}
		drv := NewExecDriver(t.TempDir(), "", runner)
		drv.helperPath = stubHelper

		_, err := drv.Screenshot(context.Background(), 0, 0)
		if err == nil || !strings.Contains(err.Error(), "could not create image from display") {
			t.Fatalf("expected screencapture stderr in error, got %v", err)
		}
		if shotPath == "" {
			t.Fatal("expected temp screenshot path")
		}
		if _, statErr := os.Stat(shotPath); !os.IsNotExist(statErr) {
			t.Errorf("temp screenshot %q was not cleaned up on failure", shotPath)
		}

		_, uiErr := drv.UITree(context.Background(), protocol.DesktopUITreeRequest{BundleID: "com.missing.App"})
		if uiErr == nil || !strings.Contains(uiErr.Error(), "no matching window") {
			t.Fatalf("expected no matching window error, got %v", uiErr)
		}
	})
}

type plainOnlyRunner struct {
	fn func(name string, args ...string) ([]byte, []byte, error)
}

func (p *plainOnlyRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	return p.fn(name, args...)
}
