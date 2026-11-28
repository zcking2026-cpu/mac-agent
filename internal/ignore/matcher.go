package ignore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

// DefaultExcludes are the built-in OS, VCS, and build-cache exclusions applied at layer 1.
var DefaultExcludes = []string{
	".git/",
	"node_modules/",
	"target/",
	"Pods/",
	"DerivedData/",
	".build/",
	"build/",
	"dist/",
	".next/",
	".nuxt/",
	".svelte-kit/",
	".turbo/",
	".venv/",
	"__pycache__/",
	".gradle/",
	".DS_Store",
	"Thumbs.db",
}

// Options configures how LoadMatcher constructs the layered ignore engine.
type Options struct {
	IncludeGit    bool
	ExtraExcludes []string
	ExtraIncludes []string
}

type compiledRule struct {
	rule    protocol.IgnoreRule
	patSegs []string
}

// Matcher evaluates ordered layered ignore and force-include rules against POSIX paths.
type Matcher struct {
	rules    []protocol.IgnoreRule
	compiled []compiledRule
}

// NewMatcherFromRules constructs a Matcher from a serialized rule list (e.g. sent in SyncPlanRequest).
func NewMatcherFromRules(rules []protocol.IgnoreRule) *Matcher {
	cloned := make([]protocol.IgnoreRule, 0, len(rules))
	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		normRule := protocol.IgnoreRule{
			Pattern:  collapseRepeatedSlashes(r.Pattern),
			BaseDir:  normalizeRelPath(r.BaseDir),
			Negated:  r.Negated,
			DirOnly:  r.DirOnly,
			Anchored: r.Anchored,
		}
		cloned = append(cloned, normRule)
		compiled = append(compiled, compileRule(normRule))
	}
	return &Matcher{
		rules:    cloned,
		compiled: compiled,
	}
}

// LoadMatcher loads built-in excludes, root + nested .gitignore files (depth-ordered),
// root .macagentignore, and per-call ExtraExcludes / ExtraIncludes from workspaceRoot.
func LoadMatcher(workspaceRoot string, opts Options) (*Matcher, error) {
	info, err := os.Stat(workspaceRoot)
	if err != nil {
		return nil, fmt.Errorf("stat workspace root %q: %w", workspaceRoot, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("workspace root %q is not a directory", workspaceRoot)
	}

	var builtinRules []protocol.IgnoreRule
	for _, pat := range DefaultExcludes {
		if opts.IncludeGit && pat == ".git/" {
			continue
		}
		if r, ok := parsePattern(pat, "", false, false); ok {
			builtinRules = append(builtinRules, r)
		}
	}

	macAgentRules, err := readIgnoreFile(filepath.Join(workspaceRoot, ".macagentignore"), "")
	if err != nil {
		return nil, err
	}

	var extraExcludeRules []protocol.IgnoreRule
	for _, pat := range opts.ExtraExcludes {
		if r, ok := parsePattern(pat, "", false, false); ok {
			extraExcludeRules = append(extraExcludeRules, r)
		}
	}

	var extraIncludeRules []protocol.IgnoreRule
	for _, pat := range opts.ExtraIncludes {
		trimmed := strings.TrimPrefix(strings.TrimSuffix(pat, "\r"), "!")
		if r, ok := parsePattern(trimmed, "", false, true); ok {
			extraIncludeRules = append(extraIncludeRules, r)
		}
	}

	gitIgnoreRules, err := loadDepthOrderedGitignores(
		workspaceRoot,
		builtinRules,
		macAgentRules,
		extraExcludeRules,
		extraIncludeRules,
	)
	if err != nil {
		return nil, err
	}

	total := len(builtinRules) + len(gitIgnoreRules) + len(macAgentRules) + len(extraExcludeRules) + len(extraIncludeRules)
	allRules := make([]protocol.IgnoreRule, 0, total)
	allRules = append(allRules, builtinRules...)
	allRules = append(allRules, gitIgnoreRules...)
	allRules = append(allRules, macAgentRules...)
	allRules = append(allRules, extraExcludeRules...)
	allRules = append(allRules, extraIncludeRules...)

	return NewMatcherFromRules(allRules), nil
}

// ExportRules returns a copy of the ordered rule list for serialization to mac-agentd.
func (m *Matcher) ExportRules() []protocol.IgnoreRule {
	if m == nil || len(m.rules) == 0 {
		return nil
	}
	out := make([]protocol.IgnoreRule, len(m.rules))
	copy(out, m.rules)
	return out
}

// ShouldIgnore reports whether relPOSIX (relative to workspace root, using '/' separators)
// should be excluded, evaluating ancestor directories and ordered override rules.
func (m *Matcher) ShouldIgnore(relPOSIX string, isDir bool) bool {
	if m == nil || len(m.compiled) == 0 {
		return false
	}
	norm := normalizeRelPath(relPOSIX)
	if norm == "" {
		return false
	}

	ignored := false
	ignoredAt := -1
	ignoredLevel := -1

	level := 0
	for i := 0; i <= len(norm); i++ {
		if i < len(norm) && norm[i] != '/' {
			continue
		}
		prefix := norm[:i]
		prefixIsDir := isDir || i < len(norm)

		for idx, cr := range m.compiled {
			if !cr.rule.Negated && ignored && idx <= ignoredAt {
				continue
			}
			if cr.rule.Negated && !ignored {
				continue
			}
			if !ruleMatches(cr, prefix, prefixIsDir) {
				continue
			}
			if !cr.rule.Negated {
				if !ignored {
					ignored = true
					ignoredAt = idx
					ignoredLevel = level
				} else {
					// Preserve the shallowest unpierced ignoredLevel so a deeper exclude does not
					// let a later unanchored negation at the deeper level pierce an excluded ancestor.
					ignoredAt = idx
				}
			} else if idx > ignoredAt && (ignoredLevel == level || cr.rule.Anchored) {
				// An unanchored negation (e.g., !.env) can override an exclusion at the same path
				// level, but only an anchored force-include (e.g., !build/keep.txt) can pierce
				// an already-excluded ancestor directory.
				ignored = false
				ignoredAt = -1
				ignoredLevel = -1
			}
		}
		level++
	}

	return ignored
}

// HasForceIncludeUnder reports whether any active negated force-include rule can match
// relDirPOSIX or a descendant path inside relDirPOSIX so directory walks do not prune early.
func (m *Matcher) HasForceIncludeUnder(relDirPOSIX string) bool {
	if m == nil || len(m.compiled) == 0 {
		return false
	}
	normDir := normalizeRelPath(relDirPOSIX)
	if normDir == "" {
		return false
	}

	// Find the latest non-negated exclude rule matching normDir or any of its ancestors.
	maxExcludeIdx := -1
	for i := 0; i <= len(normDir); i++ {
		if i < len(normDir) && normDir[i] != '/' {
			continue
		}
		prefix := normDir[:i]
		for idx, cr := range m.compiled {
			if !cr.rule.Negated && ruleMatches(cr, prefix, true) {
				if idx > maxExcludeIdx {
					maxExcludeIdx = idx
				}
			}
		}
	}

	for idx, cr := range m.compiled {
		if !cr.rule.Negated || idx <= maxExcludeIdx {
			continue
		}
		if cr.rule.Anchored {
			if ruleMatches(cr, normDir, true) || canMatchDescendant(cr, normDir) {
				return true
			}
			continue
		}
		// Unanchored negations can only keep normDir included when no ancestor remains excluded.
		if ruleMatches(cr, normDir, true) && !m.ShouldIgnore(normDir, true) {
			return true
		}
	}
	return false
}

func loadDepthOrderedGitignores(
	workspaceRoot string,
	builtinRules []protocol.IgnoreRule,
	macAgentRules []protocol.IgnoreRule,
	extraExcludeRules []protocol.IgnoreRule,
	extraIncludeRules []protocol.IgnoreRule,
) ([]protocol.IgnoreRule, error) {
	type dirItem struct {
		relPOSIX string
		absPath  string
	}

	var gitIgnoreRules []protocol.IgnoreRule
	queue := []dirItem{{relPOSIX: "", absPath: workspaceRoot}}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		giRules, err := readIgnoreFile(filepath.Join(cur.absPath, ".gitignore"), cur.relPOSIX)
		if err != nil {
			return nil, err
		}
		gitIgnoreRules = append(gitIgnoreRules, giRules...)

		entries, err := os.ReadDir(cur.absPath)
		if err != nil {
			return nil, fmt.Errorf("read directory %q: %w", cur.absPath, err)
		}

		var subdirs []string
		for _, entry := range entries {
			if entry.Type()&fs.ModeSymlink != 0 || !entry.IsDir() {
				continue
			}
			name := entry.Name()
			if name == ".git" {
				continue
			}
			subdirs = append(subdirs, name)
		}
		sort.Strings(subdirs)

		if len(subdirs) == 0 {
			continue
		}

		// Build a combined matcher for pruning already-ignored directories unless
		// higher-priority force-include rules need to descend into them.
		probeRules := make([]protocol.IgnoreRule, 0, len(builtinRules)+len(gitIgnoreRules)+len(macAgentRules)+len(extraExcludeRules)+len(extraIncludeRules))
		probeRules = append(probeRules, builtinRules...)
		probeRules = append(probeRules, gitIgnoreRules...)
		probeRules = append(probeRules, macAgentRules...)
		probeRules = append(probeRules, extraExcludeRules...)
		probeRules = append(probeRules, extraIncludeRules...)
		probeMatcher := NewMatcherFromRules(probeRules)

		for _, name := range subdirs {
			subRel := name
			if cur.relPOSIX != "" {
				subRel = cur.relPOSIX + "/" + name
			}
			if probeMatcher.ShouldIgnore(subRel, true) && !probeMatcher.HasForceIncludeUnder(subRel) {
				continue
			}
			queue = append(queue, dirItem{
				relPOSIX: subRel,
				absPath:  filepath.Join(cur.absPath, name),
			})
		}
	}

	return gitIgnoreRules, nil
}

func readIgnoreFile(filePath, baseDir string) ([]protocol.IgnoreRule, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read ignore file %q: %w", filePath, err)
	}

	content := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	lines := strings.Split(content, "\n")
	var rules []protocol.IgnoreRule
	for _, line := range lines {
		if r, ok := parsePattern(line, baseDir, true, false); ok {
			rules = append(rules, r)
		}
	}
	return rules, nil
}

func parsePattern(raw, baseDir string, fromFile bool, forceNegated bool) (protocol.IgnoreRule, bool) {
	line := strings.TrimSuffix(raw, "\r")
	if fromFile {
		line = trimTrailingUnescapedSpaces(line)
	}
	if strings.TrimSpace(line) == "" {
		return protocol.IgnoreRule{}, false
	}
	if fromFile && strings.HasPrefix(line, "#") {
		return protocol.IgnoreRule{}, false
	}

	negated := forceNegated
	if fromFile {
		if strings.HasPrefix(line, "!") {
			negated = true
			line = line[1:]
		} else if strings.HasPrefix(line, `\#`) || strings.HasPrefix(line, `\!`) {
			line = line[1:]
		}
	}
	if line == "" {
		return protocol.IgnoreRule{}, false
	}

	dirOnly := false
	if strings.HasSuffix(line, "/") {
		dirOnly = true
		line = strings.TrimRight(line, "/")
	}
	if line == "" {
		return protocol.IgnoreRule{}, false
	}

	anchored := strings.Contains(line, "/")
	line = strings.TrimLeft(line, "/")
	line = collapseRepeatedSlashes(line)
	if line == "" {
		return protocol.IgnoreRule{}, false
	}

	return protocol.IgnoreRule{
		Pattern:  line,
		BaseDir:  normalizeRelPath(baseDir),
		Negated:  negated,
		DirOnly:  dirOnly,
		Anchored: anchored,
	}, true
}

func compileRule(r protocol.IgnoreRule) compiledRule {
	if !r.Anchored || r.Pattern == "" {
		return compiledRule{rule: r}
	}
	return compiledRule{
		rule:    r,
		patSegs: collapseDoubleStars(strings.Split(r.Pattern, "/")),
	}
}

func ruleMatches(cr compiledRule, relPOSIX string, isDir bool) bool {
	if cr.rule.Pattern == "" {
		return false
	}
	if cr.rule.DirOnly && !isDir {
		return false
	}

	subPath := relPOSIX
	if cr.rule.BaseDir != "" {
		if relPOSIX == cr.rule.BaseDir {
			return false
		}
		prefix := cr.rule.BaseDir + "/"
		if !strings.HasPrefix(relPOSIX, prefix) {
			return false
		}
		subPath = relPOSIX[len(prefix):]
	}

	if !cr.rule.Anchored {
		return matchSingleSegment(cr.rule.Pattern, path.Base(subPath))
	}

	pathSegs := strings.Split(subPath, "/")
	return matchSegments(cr.patSegs, pathSegs)
}

func matchSegments(patSegs, pathSegs []string) bool {
	pLen := len(patSegs)
	sLen := len(pathSegs)
	if pLen == 0 {
		return sLen == 0
	}

	dp := make([][]bool, pLen+1)
	for i := range dp {
		dp[i] = make([]bool, sLen+1)
	}
	dp[pLen][sLen] = true

	for i := pLen - 1; i >= 0; i-- {
		pat := patSegs[i]
		if pat == "**" {
			if i == pLen-1 {
				// Trailing "**" matches one or more path segments inside the prefix.
				for j := 0; j < sLen; j++ {
					dp[i][j] = true
				}
			} else {
				for j := sLen; j >= 0; j-- {
					dp[i][j] = dp[i+1][j] || (j < sLen && dp[i][j+1])
				}
			}
			continue
		}

		for j := 0; j < sLen; j++ {
			if dp[i+1][j+1] && matchSingleSegment(pat, pathSegs[j]) {
				dp[i][j] = true
			}
		}
	}

	return dp[0][0]
}

func canMatchDescendant(cr compiledRule, dirPOSIX string) bool {
	if len(cr.patSegs) == 0 {
		return false
	}

	relDir := dirPOSIX
	if cr.rule.BaseDir != "" {
		if dirPOSIX == cr.rule.BaseDir || strings.HasPrefix(cr.rule.BaseDir, dirPOSIX+"/") {
			return isValidPatternSegs(cr.patSegs)
		}
		prefix := cr.rule.BaseDir + "/"
		if !strings.HasPrefix(dirPOSIX, prefix) {
			return false
		}
		relDir = dirPOSIX[len(prefix):]
	}

	dirSegs := strings.Split(relDir, "/")
	pLen := len(cr.patSegs)
	dLen := len(dirSegs)

	// dp[i][j]: patSegs[:i] can match dirSegs[:j].
	dp := make([][]bool, pLen+1)
	for i := range dp {
		dp[i] = make([]bool, dLen+1)
	}
	dp[0][0] = true

	closeDoubleStars := func(j int) {
		for i := 0; i < pLen-1; i++ {
			if dp[i][j] && cr.patSegs[i] == "**" {
				dp[i+1][j] = true
			}
		}
	}

	closeDoubleStars(0)
	for j := 0; j < dLen; j++ {
		for i := 0; i < pLen; i++ {
			if !dp[i][j] {
				continue
			}
			if cr.patSegs[i] == "**" {
				dp[i][j+1] = true
			} else if matchSingleSegment(cr.patSegs[i], dirSegs[j]) {
				dp[i+1][j+1] = true
			}
		}
		closeDoubleStars(j + 1)
	}

	for i := 0; i < pLen; i++ {
		if dp[i][dLen] && isValidPatternSegs(cr.patSegs[i:]) {
			return true
		}
	}
	return false
}

func isValidPatternSegs(segs []string) bool {
	for _, s := range segs {
		if s == "**" {
			continue
		}
		if _, err := path.Match(s, "x"); err != nil {
			return false
		}
	}
	return len(segs) > 0
}

func matchSingleSegment(patSeg, nameSeg string) bool {
	ok, err := path.Match(patSeg, nameSeg)
	return err == nil && ok
}

func collapseDoubleStars(segs []string) []string {
	out := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		if seg == "**" && len(out) > 0 && out[len(out)-1] == "**" {
			continue
		}
		out = append(out, seg)
	}
	return out
}

func collapseRepeatedSlashes(s string) string {
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	return s
}

func normalizeRelPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	p = collapseRepeatedSlashes(p)
	p = strings.Trim(p, "/")
	if p == "." || p == "" {
		return ""
	}
	return p
}

func trimTrailingUnescapedSpaces(s string) string {
	for len(s) > 0 && s[len(s)-1] == ' ' {
		backslashes := 0
		for i := len(s) - 2; i >= 0 && s[i] == '\\'; i-- {
			backslashes++
		}
		if backslashes%2 == 1 {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}
