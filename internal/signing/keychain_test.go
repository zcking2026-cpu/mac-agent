package signing

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

type recordedCall struct {
	name string
	args []string
}

type mockRunner struct {
	calls   []recordedCall
	handler func(call recordedCall) (stdout, stderr []byte, err error)
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	argsCopy := append([]string(nil), args...)
	call := recordedCall{name: name, args: argsCopy}
	m.calls = append(m.calls, call)
	if m.handler != nil {
		return m.handler(call)
	}
	return nil, nil, nil
}

func buildDummyMobileProvision(name, uuid, teamID, teamName, appIDName, expiryRFC3339 string) []byte {
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AppIDName</key>
	<string>%s</string>
	<key>Entitlements</key>
	<dict>
		<key>Name</key>
		<string>NestedShouldBeIgnored</string>
		<key>application-identifier</key>
		<string>%s.com.example.app</string>
	</dict>
	<key>ExpirationDate</key>
	<date>%s</date>
	<key>Name</key>
	<string>%s</string>
	<key>TeamIdentifier</key>
	<array>
		<string>%s</string>
	</array>
	<key>TeamName</key>
	<string>%s</string>
	<key>UUID</key>
	<string>%s</string>
</dict>
</plist>`, appIDName, teamID, expiryRFC3339, name, teamID, teamName, uuid)

	var out []byte
	out = append(out, 0x30, 0x82, 0x01, 0x00, 'C', 'M', 'S', 0x00)
	out = append(out, []byte(plist)...)
	out = append(out, 0x00, 0x01, 'S', 'I', 'G')
	return out
}

func TestSigningStatusParsesIdentitiesProfilesAndKeychain(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	profileDir := t.TempDir()

	kcPath := BuildKeychainPath(stateDir)
	if !strings.HasSuffix(kcPath, filepath.Join("keychains", "mac-agent-build.keychain-db")) {
		t.Fatalf("unexpected BuildKeychainPath: %q", kcPath)
	}
	if got := SigningKeyPath(configDir); got != filepath.Join(configDir, "signing.key") {
		t.Fatalf("unexpected SigningKeyPath: %q", got)
	}

	const defaultFindIdentityOutput = `Policy: Code Signing
Matching identities
  1) 1111111111111111111111111111111111111111 "Apple Development: Alice (TEAM111111)"
  2) 2222222222222222222222222222222222222222 "Apple Distribution: Old (TEAM222222)" (CSSMERR_TP_CERT_EXPIRED)
     2 identities found

Valid identities only
  1) 1111111111111111111111111111111111111111 "Apple Development: Alice (TEAM111111)"
     1 valid identities found
`

	profBytes := buildDummyMobileProvision(
		"iOS Dev Profile",
		"12345678-1234-1234-1234-1234567890AB",
		"TEAM111111",
		"Example Corp",
		"MyExampleApp",
		"2027-05-01T12:00:00Z",
	)
	profPath := filepath.Join(profileDir, "dev.mobileprovision")
	if err := os.WriteFile(profPath, profBytes, 0o644); err != nil {
		t.Fatalf("WriteFile mobileprovision: %v", err)
	}

	// Phase 1: build keychain does not exist yet -> manual_import_command populated.
	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if call.name != "security" {
				return nil, nil, fmt.Errorf("unexpected bin %q", call.name)
			}
			if reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning"}) {
				return []byte(defaultFindIdentityOutput), nil, nil
			}
			return nil, nil, fmt.Errorf("unexpected args: %v", call.args)
		},
	}

	mgr := NewExecManager(configDir, stateDir, runner, nil, []string{profileDir})
	status1, err := mgr.Status(context.Background())
	if err != nil {
		t.Fatalf("Status(no keychain) failed: %v", err)
	}
	if status1.BuildKeychainPath != kcPath {
		t.Errorf("BuildKeychainPath = %q, want %q", status1.BuildKeychainPath, kcPath)
	}
	if status1.BuildKeychainExists || status1.BuildKeychainUnlocked {
		t.Errorf("expected BuildKeychainExists=false, Unlocked=false, got exists=%v unlocked=%v", status1.BuildKeychainExists, status1.BuildKeychainUnlocked)
	}
	if status1.ManualImportCommand != "mac-agentd signing import-cert --p12 <path.p12> --profile <path.mobileprovision>" {
		t.Errorf("ManualImportCommand = %q", status1.ManualImportCommand)
	}
	if len(status1.Identities) != 2 || !status1.Identities[0].Valid || status1.Identities[1].Valid {
		t.Fatalf("unexpected Identities: %+v", status1.Identities)
	}
	if status1.Identities[0].SHA1 != "1111111111111111111111111111111111111111" ||
		status1.Identities[0].Name != "Apple Development: Alice (TEAM111111)" {
		t.Fatalf("unexpected first identity: %+v", status1.Identities[0])
	}
	if len(status1.Profiles) != 1 {
		t.Fatalf("Profiles len = %d, want 1", len(status1.Profiles))
	}
	wantExp := time.Date(2027, 5, 1, 12, 0, 0, 0, time.UTC)
	gotProf := status1.Profiles[0]
	if gotProf.Name != "iOS Dev Profile" ||
		gotProf.UUID != "12345678-1234-1234-1234-1234567890AB" ||
		gotProf.TeamID != "TEAM111111" ||
		gotProf.TeamName != "Example Corp" ||
		gotProf.AppIDName != "MyExampleApp" ||
		gotProf.Path != profPath ||
		gotProf.ExpiresAt == nil || !gotProf.ExpiresAt.Equal(wantExp) {
		t.Fatalf("unexpected parsed profile: %+v", gotProf)
	}

	// Phase 2: build keychain file exists, is unlocked, and has an identity -> ManualImportCommand omitted.
	if err := os.MkdirAll(filepath.Dir(kcPath), 0o700); err != nil {
		t.Fatalf("MkdirAll kcPath: %v", err)
	}
	if err := os.WriteFile(kcPath, []byte("dummy-kc"), 0o600); err != nil {
		t.Fatalf("WriteFile kcPath: %v", err)
	}
	const buildKCOutput = `  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "Apple Development: Build Bot (TEAM111111)"
     1 valid identities found
`
	runner2 := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			switch {
			case reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning"}):
				return []byte(defaultFindIdentityOutput), nil, nil
			case reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning", kcPath}):
				return []byte(buildKCOutput), nil, nil
			case reflect.DeepEqual(call.args, []string{"show-keychain-info", kcPath}):
				return nil, []byte(`Keychain "` + kcPath + `" lock-on-sleep timeout=1800s`), nil
			default:
				return nil, nil, fmt.Errorf("unexpected args: %v", call.args)
			}
		},
	}

	mgr2 := NewExecManager(configDir, stateDir, runner2, nil, []string{profileDir})
	status2, err := mgr2.Status(context.Background())
	if err != nil {
		t.Fatalf("Status(with keychain) failed: %v", err)
	}
	if !status2.BuildKeychainExists || !status2.BuildKeychainUnlocked {
		t.Errorf("expected Exists=true, Unlocked=true, got exists=%v unlocked=%v", status2.BuildKeychainExists, status2.BuildKeychainUnlocked)
	}
	if len(status2.BuildKeychainIdentities) != 1 || status2.BuildKeychainIdentities[0].Keychain != kcPath {
		t.Errorf("unexpected BuildKeychainIdentities: %+v", status2.BuildKeychainIdentities)
	}
	if status2.ManualImportCommand != "" {
		t.Errorf("expected empty ManualImportCommand when build keychain has identities, got %q", status2.ManualImportCommand)
	}

	// Phase 3a: locked build keychain where find-identity fails -> Status succeeds with Exists=true, Unlocked=false, ManualImportCommand="".
	runnerLockedFail := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			switch {
			case reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning"}):
				return []byte(defaultFindIdentityOutput), nil, nil
			case reflect.DeepEqual(call.args, []string{"show-keychain-info", kcPath}):
				return nil, []byte("security: SecKeychainGetSettings " + kcPath + ": User interaction is not allowed."), errors.New("exit status 36")
			case reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning", kcPath}):
				return nil, []byte("security: CSSMERR_CSP_NO_USER_INTERACTION"), errors.New("exit status 36")
			default:
				return nil, nil, fmt.Errorf("unexpected args: %v", call.args)
			}
		},
	}
	mgrLockedFail := NewExecManager(configDir, stateDir, runnerLockedFail, nil, []string{profileDir})
	status3a, err := mgrLockedFail.Status(context.Background())
	if err != nil {
		t.Fatalf("Status(locked keychain, find-identity fails) unexpectedly failed: %v", err)
	}
	if !status3a.BuildKeychainExists || status3a.BuildKeychainUnlocked {
		t.Errorf("expected Exists=true, Unlocked=false, got exists=%v unlocked=%v", status3a.BuildKeychainExists, status3a.BuildKeychainUnlocked)
	}
	if status3a.ManualImportCommand != "" {
		t.Errorf("expected empty ManualImportCommand when build keychain is locked, got %q", status3a.ManualImportCommand)
	}
	// Verify show-keychain-info ran BEFORE find-identity on kcPath.
	if len(runnerLockedFail.calls) < 3 ||
		!reflect.DeepEqual(runnerLockedFail.calls[1].args, []string{"show-keychain-info", kcPath}) ||
		!reflect.DeepEqual(runnerLockedFail.calls[2].args, []string{"find-identity", "-v", "-p", "codesigning", kcPath}) {
		t.Errorf("unexpected call order: %+v", runnerLockedFail.calls)
	}

	// Phase 3b: locked build keychain where find-identity returns 0 identities -> ManualImportCommand still empty.
	runnerLockedZero := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			switch {
			case reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning"}):
				return []byte(defaultFindIdentityOutput), nil, nil
			case reflect.DeepEqual(call.args, []string{"show-keychain-info", kcPath}):
				return nil, []byte("User interaction is not allowed."), errors.New("exit status 36")
			case reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning", kcPath}):
				return []byte("     0 valid identities found\n"), nil, nil
			default:
				return nil, nil, fmt.Errorf("unexpected args: %v", call.args)
			}
		},
	}
	mgrLockedZero := NewExecManager(configDir, stateDir, runnerLockedZero, nil, []string{profileDir})
	status3b, err := mgrLockedZero.Status(context.Background())
	if err != nil {
		t.Fatalf("Status(locked keychain, 0 identities) failed: %v", err)
	}
	if !status3b.BuildKeychainExists || status3b.BuildKeychainUnlocked || status3b.ManualImportCommand != "" {
		t.Errorf("unexpected locked 0-identity status: %+v", status3b)
	}

	// Phase 4: unlocked build keychain with 0 identities -> ManualImportCommand IS populated.
	runnerUnlockedEmpty := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			switch {
			case reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning"}):
				return []byte(defaultFindIdentityOutput), nil, nil
			case reflect.DeepEqual(call.args, []string{"show-keychain-info", kcPath}):
				return nil, []byte(`Keychain "` + kcPath + `" timeout=1800s`), nil
			case reflect.DeepEqual(call.args, []string{"find-identity", "-v", "-p", "codesigning", kcPath}):
				return []byte("     0 valid identities found\n"), nil, nil
			default:
				return nil, nil, fmt.Errorf("unexpected args: %v", call.args)
			}
		},
	}
	mgrUnlockedEmpty := NewExecManager(configDir, stateDir, runnerUnlockedEmpty, nil, []string{profileDir})
	status4, err := mgrUnlockedEmpty.Status(context.Background())
	if err != nil {
		t.Fatalf("Status(unlocked empty keychain) failed: %v", err)
	}
	if !status4.BuildKeychainExists || !status4.BuildKeychainUnlocked || status4.ManualImportCommand == "" {
		t.Errorf("expected Exists=true, Unlocked=true, non-empty ManualImportCommand, got %+v", status4)
	}
}

func TestSigningIsolatedKeychainNeverTouchesLoginOrLeaksPassword(t *testing.T) {
	t.Setenv("MAC_AGENT_BUILD_KEYCHAIN_PASSWORD", "")

	configDir := t.TempDir()
	stateDir := t.TempDir()
	profileDir := t.TempDir()
	kcPath := BuildKeychainPath(stateDir)
	keyPath := SigningKeyPath(configDir)
	audit := security.NewAuditLogger(stateDir)

	const loginKC = "/Users/dev/Library/Keychains/login.keychain-db"

	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if call.name != "security" {
				return nil, nil, fmt.Errorf("unexpected bin %q", call.name)
			}
			if len(call.args) == 0 {
				return nil, nil, errors.New("empty args")
			}
			switch call.args[0] {
			case "create-keychain":
				target := call.args[len(call.args)-1]
				if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					return nil, nil, err
				}
				if err := os.WriteFile(target, []byte("kc"), 0o600); err != nil {
					return nil, nil, err
				}
			case "list-keychains":
				if len(call.args) == 3 {
					return []byte(fmt.Sprintf("    %q\n", loginKC)), nil, nil
				}
			}
			return nil, nil, nil
		},
	}

	mgr := NewExecManager(configDir, stateDir, runner, audit, []string{profileDir})
	ctx := context.Background()

	// 1) CreateKeychain generates 0600 signing.key, creates build keychain, preserves login keychain in search list, sets timeout.
	createRes, err := mgr.CreateKeychain(ctx, protocol.SigningKeychainRequest{})
	if err != nil {
		t.Fatalf("CreateKeychain failed: %v", err)
	}
	if createRes.Action != "create" || createRes.KeychainPath != kcPath || !createRes.Exists || !createRes.Unlocked || createRes.TimeoutSec != 1800 {
		t.Fatalf("unexpected CreateKeychain result: %+v", createRes)
	}

	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile signing.key: %v", err)
	}
	kcPass := strings.TrimSpace(string(keyBytes))
	if len(kcPass) != 64 {
		t.Fatalf("signing.key len = %d, want 64 hex chars", len(kcPass))
	}
	if _, decErr := hex.DecodeString(kcPass); decErr != nil {
		t.Fatalf("signing.key is not valid hex: %v", decErr)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(keyPath)
		if statErr != nil {
			t.Fatalf("stat signing.key: %v", statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("signing.key mode = %o, want 0600", info.Mode().Perm())
		}
	}

	// Verify exact sequence of security calls and that login.keychain-db is never modified.
	if len(runner.calls) != 4 {
		t.Fatalf("CreateKeychain calls = %d, want 4 (%+v)", len(runner.calls), runner.calls)
	}
	if !reflect.DeepEqual(runner.calls[0].args, []string{"create-keychain", "-p", kcPass, kcPath}) {
		t.Errorf("call[0] = %v", runner.calls[0].args)
	}
	if !reflect.DeepEqual(runner.calls[1].args, []string{"list-keychains", "-d", "user"}) {
		t.Errorf("call[1] = %v", runner.calls[1].args)
	}
	if !reflect.DeepEqual(runner.calls[2].args, []string{"list-keychains", "-d", "user", "-s", loginKC, kcPath}) {
		t.Errorf("call[2] = %v", runner.calls[2].args)
	}
	if !reflect.DeepEqual(runner.calls[3].args, []string{"set-keychain-settings", "-lut", "1800", kcPath}) {
		t.Errorf("call[3] = %v", runner.calls[3].args)
	}

	// 2) UnlockKeychain and LockKeychain operate strictly on build keychain.
	runner.calls = nil
	unlockRes, err := mgr.UnlockKeychain(ctx, protocol.SigningKeychainRequest{TimeoutSec: 900})
	if err != nil {
		t.Fatalf("UnlockKeychain failed: %v", err)
	}
	if unlockRes.Action != "unlock" || !unlockRes.Unlocked || unlockRes.TimeoutSec != 900 || unlockRes.KeychainPath != kcPath {
		t.Fatalf("unexpected UnlockKeychain result: %+v", unlockRes)
	}
	if len(runner.calls) != 2 ||
		!reflect.DeepEqual(runner.calls[0].args, []string{"unlock-keychain", "-p", kcPass, kcPath}) ||
		!reflect.DeepEqual(runner.calls[1].args, []string{"set-keychain-settings", "-lut", "900", kcPath}) {
		t.Fatalf("UnlockKeychain calls = %+v", runner.calls)
	}

	runner.calls = nil
	lockRes, err := mgr.LockKeychain(ctx)
	if err != nil {
		t.Fatalf("LockKeychain failed: %v", err)
	}
	if lockRes.Action != "lock" || lockRes.Unlocked || lockRes.KeychainPath != kcPath {
		t.Fatalf("unexpected LockKeychain result: %+v", lockRes)
	}
	if len(runner.calls) != 1 || !reflect.DeepEqual(runner.calls[0].args, []string{"lock-keychain", kcPath}) {
		t.Fatalf("LockKeychain calls = %+v", runner.calls)
	}

	// 3) ImportCert imports .p12, sets key partition list, and copies .mobileprovision into profileDir/<UUID>.mobileprovision.
	p12Path := filepath.Join(t.TempDir(), "dev.p12")
	if err := os.WriteFile(p12Path, []byte("dummy-p12"), 0o600); err != nil {
		t.Fatalf("WriteFile p12: %v", err)
	}
	srcProfile := filepath.Join(t.TempDir(), "raw-name.mobileprovision")
	const profUUID = "AABBCCDD-1122-3344-5566-778899AABBCC"
	if err := os.WriteFile(srcProfile, buildDummyMobileProvision("Dist", profUUID, "TEAM9", "Co", "App", "2028-01-01T00:00:00Z"), 0o644); err != nil {
		t.Fatalf("WriteFile srcProfile: %v", err)
	}
	const p12Pass = "ultra-secret-p12-pass-987!"

	runner.calls = nil
	if err := mgr.ImportCert(ctx, p12Path, p12Pass, srcProfile); err != nil {
		t.Fatalf("ImportCert failed: %v", err)
	}
	if len(runner.calls) != 4 {
		t.Fatalf("ImportCert calls = %d, want 4 (%+v)", len(runner.calls), runner.calls)
	}
	if !reflect.DeepEqual(runner.calls[0].args, []string{"unlock-keychain", "-p", kcPass, kcPath}) {
		t.Errorf("ImportCert call[0] = %v", runner.calls[0].args)
	}
	if !reflect.DeepEqual(runner.calls[1].args, []string{"set-keychain-settings", "-lut", "1800", kcPath}) {
		t.Errorf("ImportCert call[1] = %v", runner.calls[1].args)
	}
	if !reflect.DeepEqual(runner.calls[2].args, []string{"import", p12Path, "-k", kcPath, "-P", p12Pass, "-T", "/usr/bin/codesign", "-T", "/usr/bin/security"}) {
		t.Errorf("ImportCert call[2] = %v", runner.calls[2].args)
	}
	if !reflect.DeepEqual(runner.calls[3].args, []string{"set-key-partition-list", "-S", "apple-tool:,apple:,codesign:", "-s", "-k", kcPass, kcPath}) {
		t.Errorf("ImportCert call[3] = %v", runner.calls[3].args)
	}

	copiedProf := filepath.Join(profileDir, profUUID+".mobileprovision")
	if _, statErr := os.Stat(copiedProf); statErr != nil {
		t.Fatalf("expected copied mobileprovision at %q: %v", copiedProf, statErr)
	}

	// Verify profile filename fallback when profile lacks UUID, and env var override for keychain password.
	noUUIDProfile := filepath.Join(t.TempDir(), "fallback-name.mobileprovision")
	if err := os.WriteFile(noUUIDProfile, buildDummyMobileProvision("NoUUID", "", "TEAM9", "Co", "App", "2028-01-01T00:00:00Z"), 0o644); err != nil {
		t.Fatalf("WriteFile noUUIDProfile: %v", err)
	}
	runner.calls = nil
	if err := mgr.ImportCert(ctx, p12Path, p12Pass, noUUIDProfile); err != nil {
		t.Fatalf("ImportCert(fallback filename) failed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(profileDir, "fallback-name.mobileprovision")); statErr != nil {
		t.Fatalf("expected fallback mobileprovision copy: %v", statErr)
	}

	// Verify none of the mutating security commands ever targeted login.keychain-db.
	for _, c := range runner.calls {
		for _, a := range c.args {
			if strings.Contains(a, "login.keychain-db") && c.args[0] != "list-keychains" {
				t.Fatalf("security command %v illegally touched login.keychain-db", c.args)
			}
		}
	}

	// 4) Error output echoing BOTH passphrases must be redacted in returned error AND in audit.jsonl.
	const envPass = "env-keychain-secret-XYZ123"
	t.Setenv("MAC_AGENT_BUILD_KEYCHAIN_PASSWORD", envPass)
	leakRunner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if len(call.args) > 0 && call.args[0] == "set-key-partition-list" {
				return nil, []byte(fmt.Sprintf("security failed with kc=%s and p12=%s", envPass, p12Pass)), fmt.Errorf("exit 1: %s %s", envPass, p12Pass)
			}
			return nil, nil, nil
		},
	}
	leakMgr := NewExecManager(configDir, stateDir, leakRunner, audit, []string{profileDir})
	err = leakMgr.ImportCert(ctx, p12Path, p12Pass, "")
	if err == nil {
		t.Fatal("expected error from leakRunner, got nil")
	}
	for _, secret := range []string{envPass, p12Pass, kcPass} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("returned error leaked secret %q: %s", secret, err.Error())
		}
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in error, got: %s", err.Error())
	}

	auditRaw, readErr := os.ReadFile(audit.Path())
	if readErr != nil {
		t.Fatalf("ReadFile audit.jsonl: %v", readErr)
	}
	auditText := string(auditRaw)
	for _, secret := range []string{envPass, p12Pass, kcPass} {
		if strings.Contains(auditText, secret) {
			t.Fatalf("audit.jsonl leaked secret %q:\n%s", secret, auditText)
		}
	}
	if !strings.Contains(auditText, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in audit.jsonl:\n%s", auditText)
	}
}
