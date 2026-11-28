package ignore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

func writeTestFile(t *testing.T, root, relPath, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestBuiltinExcludesAndIncludeGitFlag(t *testing.T) {
	ws := t.TempDir()

	wantDefault := []string{
		".git/", "node_modules/", "target/", "Pods/", "DerivedData/",
		".build/", "build/", "dist/", ".next/", ".nuxt/", ".svelte-kit/",
		".turbo/", ".venv/", "__pycache__/", ".gradle/", ".DS_Store", "Thumbs.db",
	}
	if len(DefaultExcludes) != len(wantDefault) {
		t.Fatalf("DefaultExcludes len = %d, want %d", len(DefaultExcludes), len(wantDefault))
	}
	for i, w := range wantDefault {
		if DefaultExcludes[i] != w {
			t.Fatalf("DefaultExcludes[%d] = %q, want %q", i, DefaultExcludes[i], w)
		}
	}

	mDefault, err := LoadMatcher(ws, Options{})
	if err != nil {
		t.Fatalf("LoadMatcher default: %v", err)
	}

	cases := []struct {
		path   string
		isDir  bool
		ignore bool
	}{
		{path: "node_modules/a.js", isDir: false, ignore: true},
		{path: "apps/web/node_modules/a.js", isDir: false, ignore: true},
		{path: "target/debug/app", isDir: false, ignore: true},
		{path: "src-tauri/target/release/bundle/app.dmg", isDir: false, ignore: true},
		{path: "Pods/Foo/a.m", isDir: false, ignore: true},
		{path: "DerivedData/Build/x", isDir: false, ignore: true},
		{path: ".git/config", isDir: false, ignore: true},
		{path: ".git", isDir: true, ignore: true},
		{path: "build/out.txt", isDir: false, ignore: true},
		{path: ".DS_Store", isDir: false, ignore: true},
		{path: "src/.DS_Store", isDir: false, ignore: true},
		{path: "Thumbs.db", isDir: false, ignore: true},
		{path: "src/main.swift", isDir: false, ignore: false},
		// "build" as a regular file should not match DirOnly "build/"
		{path: "build", isDir: false, ignore: false},
	}

	for _, tc := range cases {
		if got := mDefault.ShouldIgnore(tc.path, tc.isDir); got != tc.ignore {
			t.Errorf("default ShouldIgnore(%q, %v) = %v, want %v", tc.path, tc.isDir, got, tc.ignore)
		}
	}

	mIncludeGit, err := LoadMatcher(ws, Options{IncludeGit: true})
	if err != nil {
		t.Fatalf("LoadMatcher IncludeGit: %v", err)
	}
	if mIncludeGit.ShouldIgnore(".git/config", false) {
		t.Errorf("IncludeGit ShouldIgnore(.git/config, false) = true, want false")
	}
	if mIncludeGit.ShouldIgnore(".git", true) {
		t.Errorf("IncludeGit ShouldIgnore(.git, true) = true, want false")
	}
	if !mIncludeGit.ShouldIgnore("node_modules/a.js", false) {
		t.Errorf("IncludeGit ShouldIgnore(node_modules/a.js, false) = false, want true")
	}
}

func TestLayeredPrecedenceMacAgentIgnoreOverridesAll(t *testing.T) {
	ws := t.TempDir()
	writeTestFile(t, ws, ".gitignore", ".env\n*.secret\n")
	writeTestFile(t, ws, ".macagentignore", "!.env\n!build/\n*.tmp\n")

	m, err := LoadMatcher(ws, Options{})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}

	cases := []struct {
		path   string
		isDir  bool
		ignore bool
	}{
		{path: ".env", isDir: false, ignore: false},
		{path: "apps/web/.env", isDir: false, ignore: false},
		{path: "build", isDir: true, ignore: false},
		{path: "build/keep.txt", isDir: false, ignore: false},
		{path: "foo.secret", isDir: false, ignore: true},
		{path: "build/foo.secret", isDir: false, ignore: true},
		{path: "a.tmp", isDir: false, ignore: true},
		{path: "build/a.tmp", isDir: false, ignore: true},
		{path: "node_modules/pkg/index.js", isDir: false, ignore: true},
		// Unanchored !.env must not pierce already-excluded built-in dirs.
		{path: "node_modules/pkg/.env", isDir: false, ignore: true},
	}

	for _, tc := range cases {
		if got := m.ShouldIgnore(tc.path, tc.isDir); got != tc.ignore {
			t.Errorf("ShouldIgnore(%q, %v) = %v, want %v", tc.path, tc.isDir, got, tc.ignore)
		}
	}
}

func TestNestedGitignoreScoping(t *testing.T) {
	ws := t.TempDir()
	writeTestFile(t, ws, ".gitignore", "*.global\n!scoped.txt\n")
	writeTestFile(t, ws, "apps/ios/.gitignore", "local.xcconfig\n/root_only.txt\n!override.global\nscoped.txt\n")

	m, err := LoadMatcher(ws, Options{})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}

	cases := []struct {
		path   string
		isDir  bool
		ignore bool
	}{
		{path: "apps/ios/local.xcconfig", isDir: false, ignore: true},
		{path: "apps/ios/Sub/local.xcconfig", isDir: false, ignore: true},
		{path: "apps/mac/local.xcconfig", isDir: false, ignore: false},
		{path: "apps/ios/root_only.txt", isDir: false, ignore: true},
		{path: "apps/ios/Sub/root_only.txt", isDir: false, ignore: false},
		// Depth-ordered: nested .gitignore overrides root .gitignore in both directions.
		{path: "apps/ios/override.global", isDir: false, ignore: false},
		{path: "apps/mac/override.global", isDir: false, ignore: true},
		{path: "apps/ios/scoped.txt", isDir: false, ignore: true},
		{path: "apps/mac/scoped.txt", isDir: false, ignore: false},
	}

	for _, tc := range cases {
		if got := m.ShouldIgnore(tc.path, tc.isDir); got != tc.ignore {
			t.Errorf("ShouldIgnore(%q, %v) = %v, want %v", tc.path, tc.isDir, got, tc.ignore)
		}
	}
}

func TestPerCallOverridesAndCRLF(t *testing.T) {
	ws := t.TempDir()
	// Include UTF-8 BOM, CRLF line endings, comments, blank lines, and no trailing newline.
	writeTestFile(t, ws, ".gitignore", "\xef\xbb\xbf# comment\r\n\r\n*.secret\r\n!keep.secret\r\nlogs/")
	writeTestFile(t, ws, ".macagentignore", "# force include under build\r\n!build/keep.txt\r\n*.bak\r\n")

	m, err := LoadMatcher(ws, Options{
		ExtraExcludes: []string{"*.extra", "dist_extra/"},
		ExtraIncludes: []string{"important.extra", "DerivedData/custom/Info.plist", "!build/from_opt.txt"},
	})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}

	cases := []struct {
		path   string
		isDir  bool
		ignore bool
	}{
		{path: "a.secret", isDir: false, ignore: true},
		{path: "keep.secret", isDir: false, ignore: false},
		{path: "logs/app.txt", isDir: false, ignore: true},
		{path: "a.bak", isDir: false, ignore: true},
		{path: "build", isDir: true, ignore: true},
		{path: "build/keep.txt", isDir: false, ignore: false},
		{path: "build/from_opt.txt", isDir: false, ignore: false},
		{path: "build/drop.txt", isDir: false, ignore: true},
		{path: "foo.extra", isDir: false, ignore: true},
		{path: "dist_extra/out.bin", isDir: false, ignore: true},
		{path: "important.extra", isDir: false, ignore: false},
		{path: "DerivedData/custom/Info.plist", isDir: false, ignore: false},
		{path: "DerivedData/other.plist", isDir: false, ignore: true},
	}

	for _, tc := range cases {
		if got := m.ShouldIgnore(tc.path, tc.isDir); got != tc.ignore {
			t.Errorf("ShouldIgnore(%q, %v) = %v, want %v", tc.path, tc.isDir, got, tc.ignore)
		}
	}

	// Ensure no trailing '\r' leaked into exported patterns.
	for _, r := range m.ExportRules() {
		if strings.ContainsRune(r.Pattern, '\r') {
			t.Fatalf("exported rule pattern %q contains carriage return", r.Pattern)
		}
	}
}

func TestHasForceIncludeUnderAndTraversalSafety(t *testing.T) {
	ws := t.TempDir()
	writeTestFile(t, ws, ".macagentignore", "!.env\n!build/keep.txt\n!build/sub/deep.txt\n!dist/\n")

	m, err := LoadMatcher(ws, Options{
		ExtraExcludes: []string{"build/blocked/"},
		ExtraIncludes: []string{"target/debug/special.bin"},
	})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}

	dirCases := []struct {
		dir       string
		wantUnder bool
	}{
		{dir: "build", wantUnder: true},
		{dir: "build/sub", wantUnder: true},
		{dir: "build/other", wantUnder: false},
		{dir: "build/blocked", wantUnder: false},
		{dir: "dist", wantUnder: true},
		{dir: "target", wantUnder: true},
		{dir: "target/debug", wantUnder: true},
		{dir: "target/release", wantUnder: false},
		// Unanchored !.env must NOT cause WalkDir to descend into node_modules or .git.
		{dir: "node_modules", wantUnder: false},
		{dir: ".git", wantUnder: false},
		{dir: "Pods", wantUnder: false},
	}

	for _, tc := range dirCases {
		if got := m.HasForceIncludeUnder(tc.dir); got != tc.wantUnder {
			t.Errorf("HasForceIncludeUnder(%q) = %v, want %v", tc.dir, got, tc.wantUnder)
		}
	}

	// Later ExtraExcludes on build/ must defeat earlier .macagentignore !build/keep.txt.
	mBlocked, err := LoadMatcher(ws, Options{
		ExtraExcludes: []string{"build/"},
	})
	if err != nil {
		t.Fatalf("LoadMatcher blocked: %v", err)
	}
	if !mBlocked.ShouldIgnore("build/keep.txt", false) {
		t.Errorf("expected ExtraExcludes build/ to override earlier !build/keep.txt")
	}
	if mBlocked.HasForceIncludeUnder("build") {
		t.Errorf("expected HasForceIncludeUnder(build) == false when build/ is re-excluded later")
	}
}

func TestAncestorExclusionAndUnanchoredNegationPrecedence(t *testing.T) {
	// 4-rule interaction:
	// 0: build/             (excludes build at level 0)
	// 1: !build/sub/keep.txt (anchored force-include inside build/sub)
	// 2: build/sub/         (later exclude at level 1 defeats rule 1)
	// 3: !sub/              (unanchored negation at level 1 must NOT pierce excluded build/)
	m := NewMatcherFromRules([]protocol.IgnoreRule{
		{Pattern: "build", DirOnly: true},
		{Pattern: "build/sub/keep.txt", Negated: true, Anchored: true},
		{Pattern: "build/sub", DirOnly: true, Anchored: true},
		{Pattern: "sub", Negated: true, DirOnly: true},
	})

	cases := []struct {
		path   string
		isDir  bool
		ignore bool
	}{
		{path: "build", isDir: true, ignore: true},
		{path: "build/sub", isDir: true, ignore: true},
		{path: "build/sub/keep.txt", isDir: false, ignore: true},
		{path: "build/sub/other.txt", isDir: false, ignore: true},
	}
	for _, tc := range cases {
		if got := m.ShouldIgnore(tc.path, tc.isDir); got != tc.ignore {
			t.Errorf("ShouldIgnore(%q, %v) = %v, want %v", tc.path, tc.isDir, got, tc.ignore)
		}
	}
	if m.HasForceIncludeUnder("build/sub") {
		t.Errorf("HasForceIncludeUnder(build/sub) = true, want false")
	}

	// Verify equivalent layering via LoadMatcher (DefaultExcludes -> .macagentignore -> ExtraExcludes -> ExtraIncludes).
	ws := t.TempDir()
	writeTestFile(t, ws, ".macagentignore", "!build/sub/keep.txt\n")
	mLoaded, err := LoadMatcher(ws, Options{
		ExtraExcludes: []string{"build/sub/"},
		ExtraIncludes: []string{"sub/"},
	})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}
	if !mLoaded.ShouldIgnore("build/sub/keep.txt", false) {
		t.Errorf("LoadMatcher ShouldIgnore(build/sub/keep.txt, false) = false, want true")
	}
	if mLoaded.HasForceIncludeUnder("build/sub") {
		t.Errorf("LoadMatcher HasForceIncludeUnder(build/sub) = true, want false")
	}

	// When a later anchored negation overrides both build/ and build/sub/, it must succeed.
	mAnchoredWin := NewMatcherFromRules([]protocol.IgnoreRule{
		{Pattern: "build", DirOnly: true},
		{Pattern: "build/sub", DirOnly: true, Anchored: true},
		{Pattern: "build/sub", Negated: true, DirOnly: true, Anchored: true},
	})
	if mAnchoredWin.ShouldIgnore("build/sub/keep.txt", false) {
		t.Errorf("anchored !build/sub/ ShouldIgnore(build/sub/keep.txt, false) = true, want false")
	}
	if !mAnchoredWin.HasForceIncludeUnder("build/sub") {
		t.Errorf("anchored !build/sub/ HasForceIncludeUnder(build/sub) = false, want true")
	}

	// A later anchored file force-include after rule 2 & 3 still overrides build/sub/.
	mLaterInclude := NewMatcherFromRules([]protocol.IgnoreRule{
		{Pattern: "build", DirOnly: true},
		{Pattern: "build/sub/keep.txt", Negated: true, Anchored: true},
		{Pattern: "build/sub", DirOnly: true, Anchored: true},
		{Pattern: "sub", Negated: true, DirOnly: true},
		{Pattern: "build/sub/override.txt", Negated: true, Anchored: true},
	})
	if !mLaterInclude.ShouldIgnore("build/sub/keep.txt", false) {
		t.Errorf("ShouldIgnore(build/sub/keep.txt, false) = false, want true")
	}
	if mLaterInclude.ShouldIgnore("build/sub/override.txt", false) {
		t.Errorf("ShouldIgnore(build/sub/override.txt, false) = true, want false")
	}
	if !mLaterInclude.HasForceIncludeUnder("build/sub") {
		t.Errorf("HasForceIncludeUnder(build/sub) = false, want true")
	}
}

func TestGlobPatternsDirOnlyAndEscapes(t *testing.T) {
	ws := t.TempDir()
	writeTestFile(t, ws, ".gitignore", strings.Join([]string{
		"foo?.txt",
		"a/**/b.txt",
		"**/gen/*.swift",
		"logs/**",
		`\#hash.txt`,
		`\!bang.txt`,
		"/rootonly.md",
	}, "\r\n"))

	m, err := LoadMatcher(ws, Options{})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}

	cases := []struct {
		path   string
		isDir  bool
		ignore bool
	}{
		{path: "fooa.txt", isDir: false, ignore: true},
		{path: "foo.txt", isDir: false, ignore: false},
		{path: "a/b.txt", isDir: false, ignore: true},
		{path: "a/x/y/b.txt", isDir: false, ignore: true},
		{path: "gen/View.swift", isDir: false, ignore: true},
		{path: "Sources/gen/View.swift", isDir: false, ignore: true},
		{path: "logs", isDir: true, ignore: false},
		{path: "logs/a.txt", isDir: false, ignore: true},
		{path: "logs/sub/b.txt", isDir: false, ignore: true},
		{path: "#hash.txt", isDir: false, ignore: true},
		{path: "!bang.txt", isDir: false, ignore: true},
		{path: "rootonly.md", isDir: false, ignore: true},
		{path: "docs/rootonly.md", isDir: false, ignore: false},
	}

	for _, tc := range cases {
		if got := m.ShouldIgnore(tc.path, tc.isDir); got != tc.ignore {
			t.Errorf("ShouldIgnore(%q, %v) = %v, want %v", tc.path, tc.isDir, got, tc.ignore)
		}
	}
}

func TestExportRulesRoundTrip(t *testing.T) {
	ws := t.TempDir()
	writeTestFile(t, ws, ".gitignore", ".env\n*.secret\n")
	writeTestFile(t, ws, "apps/ios/.gitignore", "local.xcconfig\n")
	writeTestFile(t, ws, ".macagentignore", "!.env\n!build/keep.txt\n*.tmp\n")

	orig, err := LoadMatcher(ws, Options{
		ExtraExcludes: []string{"*.extra"},
		ExtraIncludes: []string{"keep.extra", "DerivedData/sub/Info.plist"},
	})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}

	rules := orig.ExportRules()
	rebuilt := NewMatcherFromRules(rules)

	// Mutating exported slice must not affect original matcher.
	if len(rules) > 0 {
		rules[0].Pattern = "mutated-pattern"
	}

	paths := []struct {
		path  string
		isDir bool
	}{
		{path: ".env", isDir: false},
		{path: "foo.secret", isDir: false},
		{path: "apps/ios/local.xcconfig", isDir: false},
		{path: "apps/mac/local.xcconfig", isDir: false},
		{path: "build", isDir: true},
		{path: "build/keep.txt", isDir: false},
		{path: "build/drop.txt", isDir: false},
		{path: "a.tmp", isDir: false},
		{path: "a.extra", isDir: false},
		{path: "keep.extra", isDir: false},
		{path: "DerivedData", isDir: true},
		{path: "DerivedData/sub", isDir: true},
		{path: "DerivedData/sub/Info.plist", isDir: false},
		{path: "node_modules/a.js", isDir: false},
		{path: ".git/config", isDir: false},
	}

	for _, tc := range paths {
		want := orig.ShouldIgnore(tc.path, tc.isDir)
		got := rebuilt.ShouldIgnore(tc.path, tc.isDir)
		if got != want {
			t.Errorf("round-trip ShouldIgnore(%q, %v) = %v, want %v", tc.path, tc.isDir, got, want)
		}
		if tc.isDir {
			wantUnder := orig.HasForceIncludeUnder(tc.path)
			gotUnder := rebuilt.HasForceIncludeUnder(tc.path)
			if gotUnder != wantUnder {
				t.Errorf("round-trip HasForceIncludeUnder(%q) = %v, want %v", tc.path, gotUnder, wantUnder)
			}
		}
	}
}
