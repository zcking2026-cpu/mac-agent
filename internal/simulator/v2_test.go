package simulator

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

type recordedStdinCall struct {
	name     string
	args     []string
	extraEnv map[string]string
	stdin    string
	hasStdin bool
}

type mockStdinRunner struct {
	calls   []recordedStdinCall
	handler func(call recordedStdinCall) (stdout, stderr []byte, err error)
}

func (m *mockStdinRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return m.RunWithStdin(ctx, nil, nil, name, args...)
}

func (m *mockStdinRunner) RunWithStdin(ctx context.Context, stdin io.Reader, extraEnv map[string]string, name string, args ...string) ([]byte, []byte, error) {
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
	call := recordedStdinCall{
		name:     name,
		args:     argsCopy,
		extraEnv: envCopy,
		stdin:    stdinText,
		hasStdin: hasStdin,
	}
	m.calls = append(m.calls, call)
	if m.handler != nil {
		return m.handler(call)
	}
	return nil, nil, nil
}

func floatPtr(v float64) *float64 {
	return &v
}

func TestAxeMissingReturnsStructuredDependencyError(t *testing.T) {
	const udid = "11111111-2222-3333-4444-555555555555"

	t.Run("lookup returns empty", func(t *testing.T) {
		runner := &mockStdinRunner{}
		drv := NewExecSimUIDriver(runner, func(bin string) string {
			if bin == "axe" {
				return ""
			}
			return "/usr/bin/" + bin
		})

		_, err := drv.Execute(context.Background(), udid, protocol.SimUIRequest{
			Action: "describe_ui",
		})
		if err == nil {
			t.Fatal("expected error when axe is missing, got nil")
		}
		if !errors.Is(err, ErrMissingDependency) {
			t.Fatalf("expected ErrMissingDependency, got %v", err)
		}
		var depErr *MissingDependencyError
		if !errors.As(err, &depErr) {
			t.Fatalf("expected *MissingDependencyError, got %T", err)
		}
		if depErr.Dependency != "axe" {
			t.Errorf("Dependency = %q, want %q", depErr.Dependency, "axe")
		}
		wantHint := protocol.EnvInstallRequest{
			Manager:  "brew",
			Packages: []string{"cameroncooke/axe/axe"},
		}
		if !reflect.DeepEqual(depErr.InstallHint, wantHint) {
			t.Errorf("InstallHint = %#v, want %#v", depErr.InstallHint, wantHint)
		}
		if len(runner.calls) != 0 {
			t.Errorf("expected 0 runner calls when lookupBin fails, got %d", len(runner.calls))
		}
	})

	t.Run("runner returns exec.ErrNotFound", func(t *testing.T) {
		runner := &mockStdinRunner{
			handler: func(call recordedStdinCall) ([]byte, []byte, error) {
				return nil, nil, exec.ErrNotFound
			},
		}
		drv := NewExecSimUIDriver(runner, func(bin string) string {
			return "/opt/homebrew/bin/axe"
		})

		_, err := drv.Execute(context.Background(), udid, protocol.SimUIRequest{
			Action: "tap",
			ID:     "submit_button",
		})
		if err == nil {
			t.Fatal("expected error when runner returns exec.ErrNotFound, got nil")
		}
		if !errors.Is(err, ErrMissingDependency) {
			t.Fatalf("expected ErrMissingDependency, got %v", err)
		}
		var depErr *MissingDependencyError
		if !errors.As(err, &depErr) {
			t.Fatalf("expected *MissingDependencyError, got %T", err)
		}
		if depErr.Dependency != "axe" {
			t.Errorf("Dependency = %q, want %q", depErr.Dependency, "axe")
		}
		if depErr.InstallHint.Manager != "brew" || !reflect.DeepEqual(depErr.InstallHint.Packages, []string{"cameroncooke/axe/axe"}) {
			t.Errorf("unexpected InstallHint: %#v", depErr.InstallHint)
		}
	})
}

func TestAxeAllActionsAndValidation(t *testing.T) {
	const udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
	const axePath = "/opt/homebrew/bin/axe"

	t.Run("describe_ui basic and point and utf8 truncation", func(t *testing.T) {
		runner := &mockStdinRunner{
			handler: func(call recordedStdinCall) ([]byte, []byte, error) {
				return []byte("你好世界🚀"), nil, nil
			},
		}
		drv := NewExecSimUIDriver(runner, func(string) string { return axePath })

		resp, err := drv.Execute(context.Background(), udid, protocol.SimUIRequest{
			Action:   "describe_ui",
			X:        floatPtr(120.5),
			Y:        floatPtr(340),
			MaxBytes: 7, // "你好" is 6 bytes, "世" starts at byte 6 and needs 3 bytes
		})
		if err != nil {
			t.Fatalf("Execute describe_ui returned error: %v", err)
		}
		if len(runner.calls) != 1 {
			t.Fatalf("calls = %d, want 1", len(runner.calls))
		}
		wantArgs := []string{"describe-ui", "--udid", udid, "--point", "120.5,340"}
		if runner.calls[0].name != axePath || !reflect.DeepEqual(runner.calls[0].args, wantArgs) {
			t.Errorf("got cmd (%q, %v), want (%q, %v)", runner.calls[0].name, runner.calls[0].args, axePath, wantArgs)
		}
		if resp.UDID != udid || resp.Action != "describe_ui" {
			t.Errorf("unexpected response metadata: %#v", resp)
		}
		if !resp.Truncated {
			t.Errorf("expected Truncated=true, got false")
		}
		if !utf8.ValidString(resp.Output) {
			t.Errorf("Output is not valid UTF-8: %q", resp.Output)
		}
		if resp.Output != "你好" {
			t.Errorf("Output = %q, want %q", resp.Output, "你好")
		}
	})

	t.Run("describe_ui default 65536 max_bytes cap", func(t *testing.T) {
		bigOutput := strings.Repeat("a", 70000)
		runner := &mockStdinRunner{
			handler: func(call recordedStdinCall) ([]byte, []byte, error) {
				return []byte(bigOutput), nil, nil
			},
		}
		drv := NewExecSimUIDriver(runner, func(string) string { return axePath })

		resp, err := drv.Execute(context.Background(), "booted", protocol.SimUIRequest{
			Action: "describe_ui",
		})
		if err != nil {
			t.Fatalf("Execute describe_ui returned error: %v", err)
		}
		wantArgs := []string{"describe-ui", "--udid", "booted"}
		if !reflect.DeepEqual(runner.calls[0].args, wantArgs) {
			t.Errorf("args = %v, want %v", runner.calls[0].args, wantArgs)
		}
		if !resp.Truncated || len(resp.Output) != 65536 {
			t.Errorf("Truncated=%v len=%d, want true and 65536", resp.Truncated, len(resp.Output))
		}
	})

	t.Run("tap target modes and options", func(t *testing.T) {
		cases := []struct {
			name     string
			req      protocol.SimUIRequest
			wantArgs []string
		}{
			{
				name:     "id with count and hold",
				req:      protocol.SimUIRequest{Action: "tap", ID: "login_btn", Count: 2, Hold: 0.5},
				wantArgs: []string{"tap", "--udid", udid, "--id", "login_btn", "--count", "2", "--hold", "0.5"},
			},
			{
				name:     "label",
				req:      protocol.SimUIRequest{Action: "tap", Label: "Sign In"},
				wantArgs: []string{"tap", "--udid", udid, "--label", "Sign In"},
			},
			{
				name:     "value",
				req:      protocol.SimUIRequest{Action: "tap", Value: "100%"},
				wantArgs: []string{"tap", "--udid", udid, "--value", "100%"},
			},
			{
				name:     "coordinates",
				req:      protocol.SimUIRequest{Action: "tap", X: floatPtr(150), Y: floatPtr(300.25)},
				wantArgs: []string{"tap", "--udid", udid, "-x", "150", "-y", "300.25"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &mockStdinRunner{}
				drv := NewExecSimUIDriver(runner, func(string) string { return axePath })
				resp, err := drv.Execute(context.Background(), udid, tc.req)
				if err != nil {
					t.Fatalf("Execute tap returned error: %v", err)
				}
				if resp.Action != "tap" || resp.UDID != udid {
					t.Errorf("unexpected response: %#v", resp)
				}
				if len(runner.calls) != 1 || !reflect.DeepEqual(runner.calls[0].args, tc.wantArgs) {
					t.Errorf("got args %v, want %v", runner.calls[0].args, tc.wantArgs)
				}
			})
		}
	})

	t.Run("swipe allowlisted directions map to axe gesture presets and inside selectors", func(t *testing.T) {
		cases := []struct {
			dir         string
			wantPreset  string
			insideID    string
			insideLabel string
		}{
			{dir: "up", wantPreset: "scroll-up"},
			{dir: "down", wantPreset: "scroll-down"},
			{dir: "left", wantPreset: "scroll-left"},
			{dir: "right", wantPreset: "scroll-right"},
			{dir: "scroll-up", wantPreset: "scroll-up", insideLabel: "Feed"},
			{dir: "scroll-down", wantPreset: "scroll-down", insideID: "feed_list"},
			{dir: "scroll-left", wantPreset: "scroll-left", insideID: "carousel"},
			{dir: "scroll-right", wantPreset: "scroll-right", insideLabel: "Gallery"},
		}
		for _, tc := range cases {
			runner := &mockStdinRunner{}
			drv := NewExecSimUIDriver(runner, func(string) string { return axePath })
			req := protocol.SimUIRequest{
				Action:      "swipe",
				Direction:   tc.dir,
				InsideID:    tc.insideID,
				InsideLabel: tc.insideLabel,
			}
			_, err := drv.Execute(context.Background(), udid, req)
			if err != nil {
				t.Fatalf("Execute swipe %q returned error: %v", tc.dir, err)
			}
			want := []string{"gesture", tc.wantPreset, "--udid", udid}
			if tc.insideID != "" {
				want = append(want, "--inside-id", tc.insideID)
			}
			if tc.insideLabel != "" {
				want = append(want, "--inside-label", tc.insideLabel)
			}
			if !reflect.DeepEqual(runner.calls[0].args, want) {
				t.Errorf("direction %q args = %v, want %v", tc.dir, runner.calls[0].args, want)
			}
		}
	})

	t.Run("type pipes text via stdin preserving quotes and unicode", func(t *testing.T) {
		runner := &mockStdinRunner{}
		drv := NewExecSimUIDriver(runner, func(string) string { return axePath })
		inputText := "-leading-dash \"quoted\" 'single' 你好世界 🚀"

		_, err := drv.Execute(context.Background(), udid, protocol.SimUIRequest{
			Action: "type",
			Text:   inputText,
		})
		if err != nil {
			t.Fatalf("Execute type returned error: %v", err)
		}
		if len(runner.calls) != 1 {
			t.Fatalf("calls = %d, want 1", len(runner.calls))
		}
		call := runner.calls[0]
		wantArgs := []string{"type", "--stdin", "--udid", udid}
		if !reflect.DeepEqual(call.args, wantArgs) {
			t.Errorf("args = %v, want %v", call.args, wantArgs)
		}
		if !call.hasStdin || call.stdin != inputText {
			t.Errorf("stdin = (%v, %q), want (true, %q)", call.hasStdin, call.stdin, inputText)
		}
	})

	t.Run("button allowlisted buttons and optional duration", func(t *testing.T) {
		buttons := []string{"home", "lock", "side-button", "siri", "apple-pay"}
		for _, btn := range buttons {
			runner := &mockStdinRunner{}
			drv := NewExecSimUIDriver(runner, func(string) string { return axePath })
			req := protocol.SimUIRequest{
				Action: "button",
				Button: btn,
			}
			if btn == "siri" {
				req.Duration = 1.5
			}
			_, err := drv.Execute(context.Background(), udid, req)
			if err != nil {
				t.Fatalf("Execute button %q returned error: %v", btn, err)
			}
			want := []string{"button", btn, "--udid", udid}
			if btn == "siri" {
				want = append(want, "--duration", "1.5")
			}
			if !reflect.DeepEqual(runner.calls[0].args, want) {
				t.Errorf("button %q args = %v, want %v", btn, runner.calls[0].args, want)
			}
		}
	})

	t.Run("validation rejections", func(t *testing.T) {
		invalidCases := []struct {
			name string
			udid string
			req  protocol.SimUIRequest
		}{
			{"empty udid", "", protocol.SimUIRequest{Action: "describe_ui"}},
			{"dash udid", "-booted", protocol.SimUIRequest{Action: "describe_ui"}},
			{"unknown action", udid, protocol.SimUIRequest{Action: "pinch"}},
			{"describe_ui partial point X", udid, protocol.SimUIRequest{Action: "describe_ui", X: floatPtr(10)}},
			{"describe_ui NaN point", udid, protocol.SimUIRequest{Action: "describe_ui", X: floatPtr(math.NaN()), Y: floatPtr(10)}},
			{"describe_ui negative max_bytes", udid, protocol.SimUIRequest{Action: "describe_ui", MaxBytes: -1}},
			{"tap no selector", udid, protocol.SimUIRequest{Action: "tap"}},
			{"tap id and label conflict", udid, protocol.SimUIRequest{Action: "tap", ID: "a", Label: "b"}},
			{"tap id and coords conflict", udid, protocol.SimUIRequest{Action: "tap", ID: "a", X: floatPtr(1), Y: floatPtr(2)}},
			{"tap label and value conflict", udid, protocol.SimUIRequest{Action: "tap", Label: "a", Value: "v"}},
			{"tap only X coordinate", udid, protocol.SimUIRequest{Action: "tap", X: floatPtr(10)}},
			{"tap leading dash id", udid, protocol.SimUIRequest{Action: "tap", ID: "--help"}},
			{"tap NUL label", udid, protocol.SimUIRequest{Action: "tap", Label: "bad\x00label"}},
			{"tap negative count", udid, protocol.SimUIRequest{Action: "tap", ID: "ok", Count: -1}},
			{"tap negative hold", udid, protocol.SimUIRequest{Action: "tap", ID: "ok", Hold: -0.5}},
			{"swipe invalid direction", udid, protocol.SimUIRequest{Action: "swipe", Direction: "diagonal"}},
			{"swipe leading dash inside_id", udid, protocol.SimUIRequest{Action: "swipe", Direction: "up", InsideID: "-bad"}},
			{"swipe NUL inside_label", udid, protocol.SimUIRequest{Action: "swipe", Direction: "up", InsideLabel: "bad\x00"}},
			{"type empty text", udid, protocol.SimUIRequest{Action: "type", Text: ""}},
			{"button invalid name", udid, protocol.SimUIRequest{Action: "button", Button: "power"}},
			{"button negative duration", udid, protocol.SimUIRequest{Action: "button", Button: "home", Duration: -1}},
		}

		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &mockStdinRunner{}
				drv := NewExecSimUIDriver(runner, func(string) string { return axePath })
				_, err := drv.Execute(context.Background(), tc.udid, tc.req)
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				if len(runner.calls) != 0 {
					t.Errorf("expected 0 runner calls on validation failure, got %d", len(runner.calls))
				}
			})
		}
	})
}

func TestSimDebugAllSixActions(t *testing.T) {
	const udid = "11111111-2222-3333-4444-555555555555"

	t.Run("openurl", func(t *testing.T) {
		runner := &mockStdinRunner{}
		drv := NewExecSimDebugDriver(runner)
		resp, err := drv.Execute(context.Background(), udid, protocol.SimDebugRequest{
			Action: "openurl",
			URL:    "myapp://profile/42?tab=settings",
		})
		if err != nil {
			t.Fatalf("Execute openurl returned error: %v", err)
		}
		if resp.UDID != udid || resp.Action != "openurl" {
			t.Errorf("unexpected response: %#v", resp)
		}
		want := []string{"simctl", "openurl", udid, "myapp://profile/42?tab=settings"}
		if len(runner.calls) != 1 || runner.calls[0].name != "xcrun" || !reflect.DeepEqual(runner.calls[0].args, want) {
			t.Errorf("got (%q, %v), want (%q, %v)", runner.calls[0].name, runner.calls[0].args, "xcrun", want)
		}
	})

	t.Run("push writes temp json and cleans up", func(t *testing.T) {
		var capturedPath string
		var capturedPayload map[string]any
		runner := &mockStdinRunner{
			handler: func(call recordedStdinCall) ([]byte, []byte, error) {
				if len(call.args) != 5 {
					t.Fatalf("unexpected args len: %v", call.args)
				}
				capturedPath = call.args[4]
				data, err := os.ReadFile(capturedPath)
				if err != nil {
					t.Fatalf("temp json not readable during runner execution: %v", err)
				}
				if err := json.Unmarshal(data, &capturedPayload); err != nil {
					t.Fatalf("temp file is not valid JSON: %v", err)
				}
				return []byte("pushed\n"), nil, nil
			},
		}
		drv := NewExecSimDebugDriver(runner)
		payload := map[string]any{
			"aps": map[string]any{
				"alert": "Hello!",
				"badge": float64(1),
			},
		}
		resp, err := drv.Execute(context.Background(), udid, protocol.SimDebugRequest{
			Action:   "push",
			BundleID: "com.example.App",
			Payload:  payload,
		})
		if err != nil {
			t.Fatalf("Execute push returned error: %v", err)
		}
		if resp.Output != "pushed" {
			t.Errorf("Output = %q, want %q", resp.Output, "pushed")
		}
		if capturedPath == "" {
			t.Fatal("temp file path was empty")
		}
		if _, err := os.Stat(capturedPath); !os.IsNotExist(err) {
			t.Errorf("expected temp push file %q to be deleted, stat err = %v", capturedPath, err)
		}
		wantPrefix := []string{"simctl", "push", udid, "com.example.App"}
		if !reflect.DeepEqual(runner.calls[0].args[:4], wantPrefix) {
			t.Errorf("args prefix = %v, want %v", runner.calls[0].args[:4], wantPrefix)
		}
		if !reflect.DeepEqual(capturedPayload, payload) {
			t.Errorf("captured payload = %#v, want %#v", capturedPayload, payload)
		}
	})

	t.Run("push cleans up temp file even on command failure", func(t *testing.T) {
		var capturedPath string
		runner := &mockStdinRunner{
			handler: func(call recordedStdinCall) ([]byte, []byte, error) {
				capturedPath = call.args[4]
				return nil, []byte("device not booted"), errors.New("exit status 1")
			},
		}
		drv := NewExecSimDebugDriver(runner)
		_, err := drv.Execute(context.Background(), udid, protocol.SimDebugRequest{
			Action:   "push",
			BundleID: "com.example.App",
			Payload:  map[string]any{"aps": map[string]any{"alert": "fail"}},
		})
		if err == nil || !strings.Contains(err.Error(), "device not booted") {
			t.Fatalf("expected stderr in error, got %v", err)
		}
		if capturedPath == "" {
			t.Fatal("temp file path was empty")
		}
		if _, statErr := os.Stat(capturedPath); !os.IsNotExist(statErr) {
			t.Errorf("expected temp file %q to be deleted after failure, stat err = %v", capturedPath, statErr)
		}
	})

	t.Run("privacy allowlisted actions and services", func(t *testing.T) {
		services := []string{
			"all", "calendar", "contacts-limited", "contacts",
			"location", "location-always", "photos-add", "photos",
			"media-library", "microphone", "motion", "reminders",
			"siri", "camera",
		}
		actions := []string{"grant", "revoke", "reset"}
		for _, act := range actions {
			for _, svc := range services {
				runner := &mockStdinRunner{}
				drv := NewExecSimDebugDriver(runner)
				req := protocol.SimDebugRequest{
					Action:        "privacy",
					PrivacyAction: act,
					Service:       svc,
					BundleID:      "com.example.App",
				}
				if act == "reset" && svc == "all" {
					req.BundleID = "" // optional bundle_id
				}
				_, err := drv.Execute(context.Background(), udid, req)
				if err != nil {
					t.Fatalf("privacy (%s, %s) returned error: %v", act, svc, err)
				}
				want := []string{"simctl", "privacy", udid, act, svc}
				if req.BundleID != "" {
					want = append(want, req.BundleID)
				}
				if !reflect.DeepEqual(runner.calls[0].args, want) {
					t.Errorf("privacy (%s, %s) args = %v, want %v", act, svc, runner.calls[0].args, want)
				}
			}
		}
	})

	t.Run("appearance", func(t *testing.T) {
		for _, mode := range []string{"light", "dark"} {
			runner := &mockStdinRunner{}
			drv := NewExecSimDebugDriver(runner)
			_, err := drv.Execute(context.Background(), udid, protocol.SimDebugRequest{
				Action:     "appearance",
				Appearance: mode,
			})
			if err != nil {
				t.Fatalf("appearance %q returned error: %v", mode, err)
			}
			want := []string{"simctl", "ui", udid, "appearance", mode}
			if !reflect.DeepEqual(runner.calls[0].args, want) {
				t.Errorf("args = %v, want %v", runner.calls[0].args, want)
			}
		}
	})

	t.Run("pbcopy pipes text via stdin", func(t *testing.T) {
		runner := &mockStdinRunner{}
		drv := NewExecSimDebugDriver(runner)
		text := "-flag-like 'text' 世界 📋"
		_, err := drv.Execute(context.Background(), udid, protocol.SimDebugRequest{
			Action: "pbcopy",
			Text:   text,
		})
		if err != nil {
			t.Fatalf("pbcopy returned error: %v", err)
		}
		want := []string{"simctl", "pbcopy", udid}
		if runner.calls[0].name != "xcrun" || !reflect.DeepEqual(runner.calls[0].args, want) {
			t.Errorf("got (%q, %v), want (%q, %v)", runner.calls[0].name, runner.calls[0].args, "xcrun", want)
		}
		if !runner.calls[0].hasStdin || runner.calls[0].stdin != text {
			t.Errorf("stdin = (%v, %q), want (true, %q)", runner.calls[0].hasStdin, runner.calls[0].stdin, text)
		}
	})

	t.Run("location set and clear", func(t *testing.T) {
		runner := &mockStdinRunner{}
		drv := NewExecSimDebugDriver(runner)

		_, err := drv.Execute(context.Background(), udid, protocol.SimDebugRequest{
			Action:         "location",
			LocationAction: "set",
			Latitude:       floatPtr(37.7749),
			Longitude:      floatPtr(-122.4194),
		})
		if err != nil {
			t.Fatalf("location set returned error: %v", err)
		}
		wantSet := []string{"simctl", "location", udid, "set", "37.774900,-122.419400"}
		if !reflect.DeepEqual(runner.calls[0].args, wantSet) {
			t.Errorf("location set args = %v, want %v", runner.calls[0].args, wantSet)
		}

		_, err = drv.Execute(context.Background(), udid, protocol.SimDebugRequest{
			Action:         "location",
			LocationAction: "clear",
		})
		if err != nil {
			t.Fatalf("location clear returned error: %v", err)
		}
		wantClear := []string{"simctl", "location", udid, "clear"}
		if !reflect.DeepEqual(runner.calls[1].args, wantClear) {
			t.Errorf("location clear args = %v, want %v", runner.calls[1].args, wantClear)
		}
	})

	t.Run("validation rejections", func(t *testing.T) {
		invalidCases := []struct {
			name string
			udid string
			req  protocol.SimDebugRequest
		}{
			{"invalid udid", "-booted", protocol.SimDebugRequest{Action: "appearance", Appearance: "dark"}},
			{"unknown action", udid, protocol.SimDebugRequest{Action: "reboot"}},
			{"openurl empty", udid, protocol.SimDebugRequest{Action: "openurl", URL: ""}},
			{"openurl whitespace", udid, protocol.SimDebugRequest{Action: "openurl", URL: "https://example.com/a b"}},
			{"openurl leading dash", udid, protocol.SimDebugRequest{Action: "openurl", URL: "-help"}},
			{"openurl NUL", udid, protocol.SimDebugRequest{Action: "openurl", URL: "https://a\x00b"}},
			{"push bad bundle id", udid, protocol.SimDebugRequest{Action: "push", BundleID: "-bad", Payload: map[string]any{"aps": map[string]any{}}}},
			{"push nil payload", udid, protocol.SimDebugRequest{Action: "push", BundleID: "com.example.app"}},
			{"push empty payload", udid, protocol.SimDebugRequest{Action: "push", BundleID: "com.example.app", Payload: map[string]any{}}},
			{"privacy bad action", udid, protocol.SimDebugRequest{Action: "privacy", PrivacyAction: "allow", Service: "camera"}},
			{"privacy bad service", udid, protocol.SimDebugRequest{Action: "privacy", PrivacyAction: "grant", Service: "bluetooth"}},
			{"privacy bad bundle id", udid, protocol.SimDebugRequest{Action: "privacy", PrivacyAction: "grant", Service: "camera", BundleID: "-bad"}},
			{"appearance invalid", udid, protocol.SimDebugRequest{Action: "appearance", Appearance: "high-contrast"}},
			{"pbcopy empty text", udid, protocol.SimDebugRequest{Action: "pbcopy", Text: ""}},
			{"location invalid action", udid, protocol.SimDebugRequest{Action: "location", LocationAction: "move"}},
			{"location missing coords", udid, protocol.SimDebugRequest{Action: "location", LocationAction: "set", Latitude: floatPtr(10)}},
			{"location lat below -90", udid, protocol.SimDebugRequest{Action: "location", LocationAction: "set", Latitude: floatPtr(-90.001), Longitude: floatPtr(0)}},
			{"location lat above 90", udid, protocol.SimDebugRequest{Action: "location", LocationAction: "set", Latitude: floatPtr(90.001), Longitude: floatPtr(0)}},
			{"location lon below -180", udid, protocol.SimDebugRequest{Action: "location", LocationAction: "set", Latitude: floatPtr(0), Longitude: floatPtr(-180.001)}},
			{"location lon above 180", udid, protocol.SimDebugRequest{Action: "location", LocationAction: "set", Latitude: floatPtr(0), Longitude: floatPtr(180.001)}},
			{"location NaN lat", udid, protocol.SimDebugRequest{Action: "location", LocationAction: "set", Latitude: floatPtr(math.NaN()), Longitude: floatPtr(0)}},
			{"location Inf lon", udid, protocol.SimDebugRequest{Action: "location", LocationAction: "set", Latitude: floatPtr(0), Longitude: floatPtr(math.Inf(1))}},
		}

		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &mockStdinRunner{}
				drv := NewExecSimDebugDriver(runner)
				_, err := drv.Execute(context.Background(), tc.udid, tc.req)
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				if len(runner.calls) != 0 {
					t.Errorf("expected 0 runner calls on validation failure, got %d", len(runner.calls))
				}
			})
		}
	})
}
