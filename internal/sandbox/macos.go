package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/fencesandbox/fence/internal/config"
	"github.com/fencesandbox/fence/internal/fencelog"
)

// sessionSuffix is a unique identifier for this process session.
var sessionSuffix = generateSessionSuffix()

func generateSessionSuffix() string {
	bytes := make([]byte, 8)
	if _, err := rand.Read(bytes); err != nil {
		panic("failed to generate session suffix: " + err.Error())
	}
	return "_" + hex.EncodeToString(bytes)[:9] + "_SBX"
}

// MacOSSandboxParams contains parameters for macOS sandbox wrapping.
type MacOSSandboxParams struct {
	Command                 string
	WorkingDirectory        string
	NeedsNetworkRestriction bool
	HTTPProxyPort           int
	SOCKSProxyPort          int
	// ExternalProxy says the two ports are one proxy of the caller's
	// (Manager.SetExternalProxy): the command connects to it, and neither
	// binds its port nor is given a proxy variable.
	ExternalProxy       bool
	AllowUnixSockets    []string
	AllowAllUnixSockets bool
	TMPDIRSocketPaths   []string
	AllowLocalBinding   bool
	AllowLocalOutbound  bool
	// LocalOutboundPorts narrow AllowLocalOutbound to these ports of
	// localhost, when there are any. LocalBindingPorts are ports the
	// command listens on, and connects to, without AllowLocalBinding.
	LocalOutboundPorts []int
	LocalBindingPorts  []int
	MachLookup         []string
	MachRegister       []string
	SysctlRead         []string
	SystemInfo         []string
	// ReportAllowed has the system log what the wildcard entries of
	// MachLookup, MachRegister, SysctlRead and SystemInfo allow.
	ReportAllowed   bool
	DefaultDenyRead bool
	StrictDenyRead  bool
	ReadAllowPaths  []string
	ReadDenyPaths   []string
	WriteAllowPaths []string
	// WriteCarveOutPaths are the allow entries that may reopen a denyWrite
	// path. Fence's default write paths are deliberately not among them.
	WriteCarveOutPaths []string
	WriteDenyPaths     []string
	DeniedExecPaths    []string
	AllowPty           bool
	AllowGitConfig     bool
}

// GlobToRegex converts a glob pattern to a regex for macOS sandbox profiles.
func GlobToRegex(glob string) string {
	result := "^"

	// Escape regex special characters (except glob chars)
	escaped := regexp.QuoteMeta(glob)

	// Restore glob patterns and convert them
	// Order matters: ** before *
	escaped = strings.ReplaceAll(escaped, `\*\*/`, "(.*/)?")
	escaped = strings.ReplaceAll(escaped, `\*\*`, ".*")
	escaped = strings.ReplaceAll(escaped, `\*`, "[^/]*")
	escaped = strings.ReplaceAll(escaped, `\?`, "[^/]")

	result += escaped + "$"
	return result
}

// escapePath escapes a path for sandbox profile using JSON encoding.
func escapePath(path string) string {
	// Use Go's string quoting which handles escaping
	return fmt.Sprintf("%q", path)
}

// getAncestorDirectories returns all ancestor directories of a path.
func getAncestorDirectories(pathStr string) []string {
	var ancestors []string
	current := filepath.Dir(pathStr)

	for current != "/" && current != "." {
		ancestors = append(ancestors, current)
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}

	return ancestors
}

// macOS root-path aliases: the sealed system volume exposes these top-level
// entries as symlinks to /private/*. Seatbelt matches kernel-resolved paths,
// so path rules must be emitted for both spellings; NormalizePath only
// resolves them for non-glob paths that already exist.
var macOSPathAliases = []struct{ root, mirror string }{
	{"/tmp", "/private/tmp"},
	{"/var", "/private/var"},
	{"/etc", "/private/etc"},
}

// expandMacOSPathAliases mirrors each path to its /private/* equivalent (and
// vice versa). Symlink resolution can fail when paths don't exist yet, and
// globs are never resolved, so adding both variants ensures sandbox rules
// match kernel-resolved paths.
func expandMacOSPathAliases(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		seen[p] = true
	}

	var additions []string
	for _, p := range paths {
		for _, a := range macOSPathAliases {
			var mirror string
			switch {
			case p == a.root:
				mirror = a.mirror
			case p == a.mirror:
				mirror = a.root
			case strings.HasPrefix(p, a.root+"/"):
				mirror = a.mirror + p[len(a.root):]
			case strings.HasPrefix(p, a.mirror+"/"):
				mirror = a.root + p[len(a.mirror):]
			}
			if mirror != "" && !seen[mirror] {
				seen[mirror] = true
				additions = append(additions, mirror)
			}
		}
	}

	return append(paths, additions...)
}

// seatbeltPathSpellings returns the macOS spellings a path pattern may take at
// runtime. On macOS the classic root aliases (/tmp, /var, /etc) are symlinks to
// /private/* and seatbelt rules match the kernel-resolved path, so a rule
// emitted for only one spelling silently misses the other (a deny doesn't
// deny, an allow doesn't allow). NormalizePath only resolves symlinks for
// non-glob paths that already exist, so globs (and not-yet-existing literals)
// keep the user's spelling — mirror them via expandMacOSPathAliases, which is
// pure string-prefix logic and works for globs.
func seatbeltPathSpellings(pathPattern string) []string {
	return expandMacOSPathAliases([]string{NormalizePath(pathPattern)})
}

// seatbeltRuleBuilder preserves first-seen rule order while skipping duplicates.
// Each addRule call must provide exactly one Seatbelt rule, split across lines.
type seatbeltRuleBuilder struct {
	rules []string
	seen  map[string]struct{}
}

func newSeatbeltRuleBuilder() *seatbeltRuleBuilder {
	return &seatbeltRuleBuilder{
		seen: make(map[string]struct{}),
	}
}

func (b *seatbeltRuleBuilder) addRule(ruleLines ...string) {
	if len(ruleLines) == 0 {
		return
	}

	key := strings.Join(ruleLines, "\n")
	if _, ok := b.seen[key]; ok {
		return
	}

	b.seen[key] = struct{}{}
	b.rules = append(b.rules, ruleLines...)
}

// darwinUserFolderPattern matches the per-user temporary (T) and cache (C)
// folders of macOS, /var/folders/XX/YYY/{T,C}.
var darwinUserFolderPattern = regexp.MustCompile(`^/(private/)?var/folders/[^/]{2}/[^/]+/[TC]/?$`)

// darwinUserTempDir returns the per-user temporary folder macOS reports
// through confstr (getconf DARWIN_USER_TEMP_DIR), or "" when it is unknown.
// Unlike TMPDIR it does not depend on the environment, and it is the folder
// Xcode's tools (xcrun, clang, dsymutil) use whatever TMPDIR says.
// A variable so tests can replace it.
var darwinUserTempDir = sync.OnceValue(func() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	out, err := exec.Command("/usr/bin/getconf", "DARWIN_USER_TEMP_DIR").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
})

// getMacOSUserFolders returns the per-user folder of macOS,
// /var/folders/XX/YYY (the parent of the T and C folders), in its /var and
// /private/var spellings. It is found from darwinUserTempDir and from TMPDIR;
// nil when neither names such a folder.
func getMacOSUserFolders() []string {
	var folders []string
	for _, dir := range []string{darwinUserTempDir(), os.Getenv("TMPDIR")} {
		if !darwinUserFolderPattern.MatchString(dir) {
			continue
		}
		parent := filepath.Dir(filepath.Clean(dir))
		for _, spelling := range expandMacOSPathAliases([]string{parent}) {
			if !slices.Contains(folders, spelling) {
				folders = append(folders, spelling)
			}
		}
	}
	return folders
}

// macOSProfileDirName is the folder of the Seatbelt profile files, under the
// per-user temporary folder.
const macOSProfileDirName = "fence-profiles"

// macOSProfileDir returns the folder the Seatbelt profile files are written
// to: under the per-user temporary folder of macOS, which only the user can
// enter and which does not depend on TMPDIR, so every Fence run of a user
// agrees on it and denies writing to it.
func macOSProfileDir() string {
	base := darwinUserTempDir()
	if !filepath.IsAbs(base) {
		base = os.TempDir()
	}
	return filepath.Join(base, macOSProfileDirName)
}

// writeMacOSProfile writes a Seatbelt profile to a new file of dir, readable
// and writable by the user only, and returns its path. sandbox-exec reads it
// once, when it starts.
func writeMacOSProfile(dir, profile string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("failed to create sandbox profile directory: %w", err)
	}
	// A folder someone else prepared (a link, or open to other users) could
	// swap the profile before sandbox-exec reads it.
	info, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("failed to check sandbox profile directory: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("sandbox profile directory %s must be a directory only its owner can access (mode %s)", dir, info.Mode())
	}

	file, err := os.CreateTemp(dir, "profile-*.sb")
	if err != nil {
		return "", fmt.Errorf("failed to create sandbox profile file: %w", err)
	}
	_, err = file.WriteString(profile)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(file.Name())
		return "", fmt.Errorf("failed to write sandbox profile file: %w", err)
	}
	return file.Name(), nil
}

// reportModifier is what a wildcard allow rule ends with when the system
// is to log each operation it allows (macos.reportAllowed), "" otherwise.
// The log line reads "allow OPERATION NAME" where a refusal reads
// "deny(1) OPERATION NAME"; the message is the profile's tag, as on a
// refusal.
func reportModifier(report bool, logTag string) string {
	if !report {
		return ""
	}
	return fmt.Sprintf(" (with report) (with message %q)", logTag)
}

// buildMachPermissionRule allows a Mach service by name, by prefix
// (trailing "*") or all of them ("*"). report ends the two wildcard forms.
func buildMachPermissionRule(operation, pattern, report string) string {
	if pattern == "*" {
		return fmt.Sprintf("(allow %s%s)", operation, report)
	}
	if strings.HasSuffix(pattern, "*") {
		regex := "^" + regexp.QuoteMeta(strings.TrimSuffix(pattern, "*"))
		regex = strings.ReplaceAll(regex, `"`, `\"`)
		return fmt.Sprintf(`(allow %s (global-name-regex #"%s")%s)`, operation, regex, report)
	}
	return fmt.Sprintf("(allow %s (global-name %s))", operation, escapePath(pattern))
}

func writeMachPermissionRules(profile *strings.Builder, operation string, patterns []string, report string) {
	if len(patterns) == 0 {
		return
	}
	if slices.Contains(patterns, "*") {
		profile.WriteString(buildMachPermissionRule(operation, "*", report) + "\n")
		return
	}
	for _, pattern := range patterns {
		profile.WriteString(buildMachPermissionRule(operation, pattern, report) + "\n")
		if operation == "mach-lookup" {
			profile.WriteString(buildXPCLookupRule(pattern, report) + "\n")
		}
	}
}

// buildXPCLookupRule allows looking up the XPC service of a name or prefix:
// a service bundled with a framework or an app extension is looked up by
// its XPC service name, which a global-name rule does not match. The
// system's log writes such a lookup as "NAME (xpc)", and a refused one is
// often not logged at all: a lookup entry covers both.
func buildXPCLookupRule(pattern, report string) string {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return fmt.Sprintf("(allow mach-lookup (xpc-service-name-prefix %s)%s)", escapePath(prefix), report)
	}
	return fmt.Sprintf("(allow mach-lookup (xpc-service-name %s))", escapePath(pattern))
}

// writeSystemInfoRules lets a command ask for kinds of system information
// (system-info), which the profile refuses otherwise: "vfs.disk-space", or
// all of them ("*").
func writeSystemInfoRules(profile *strings.Builder, kinds []string, report string) {
	if slices.Contains(kinds, "*") {
		fmt.Fprintf(profile, "(allow system-info%s)\n", report)
		return
	}
	for _, kind := range kinds {
		fmt.Fprintf(profile, "(allow system-info (info-type %s))\n", escapePath(kind))
	}
}

// writeSysctlReadRules lets a command read more system values than the
// built-in list: exact names, prefixes ("hw.optional.*"), or all ("*").
func writeSysctlReadRules(profile *strings.Builder, patterns []string, report string) {
	if slices.Contains(patterns, "*") {
		fmt.Fprintf(profile, "(allow sysctl-read%s)\n", report)
		return
	}
	for _, pattern := range patterns {
		if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
			fmt.Fprintf(profile, "(allow sysctl-read (sysctl-name-prefix %s)%s)\n", escapePath(prefix), report)
			continue
		}
		fmt.Fprintf(profile, "(allow sysctl-read (sysctl-name %s))\n", escapePath(pattern))
	}
}

func buildFileSystemRegexRule(operation, regex, logTag string) string {
	// Seatbelt #"..." is a raw regex literal. We need to escape any double
	// quotes inside the regex string.
	escapedRegex := strings.ReplaceAll(regex, `"`, `\"`)
	return fmt.Sprintf("(%s\n  (regex #\"%s\")\n  (with message %q))", operation, escapedRegex, logTag)
}

// generateReadRules generates filesystem read rules for the sandbox profile.
func generateReadRules(defaultDenyRead, strictDenyRead bool, allowPaths, denyPaths []string, logTag string) []string {
	builder := newSeatbeltRuleBuilder()

	if defaultDenyRead {
		// When defaultDenyRead is enabled:
		// 1. Allow file-read-metadata globally (needed for directory traversal, stat, etc.)
		// 2. Allow file-read-data and file-read-xattr only for system paths +
		//    user-specified allowRead paths. Extended attributes are an operation
		//    of their own: without it a backup tool reports every file as
		//    unreadable, and a tool that asks for one attribute is told no.
		// This lets programs see what files exist but not read their contents.

		// Allow metadata operations globally (stat, readdir, etc.) and root dir (for path resolution)
		builder.addRule("(allow file-read-metadata)")
		builder.addRule(`(allow file-read-data (literal "/"))`)

		// Allow reading data from essential system paths
		if !strictDenyRead {
			for _, systemPath := range GetDefaultReadablePaths() {
				for _, op := range seatbeltReadOps {
					builder.addRule(
						fmt.Sprintf("(allow %s", op),
						fmt.Sprintf("  (subpath %s))", escapePath(systemPath)),
					)
				}
			}
		}

		// Allow reading data from user-specified paths
		for _, pathPattern := range allowPaths {
			// Emit both /tmp and /private/tmp spellings so the allow matches the
			// kernel-resolved path (see seatbeltPathSpellings).
			for _, normalized := range seatbeltPathSpellings(pathPattern) {
				for _, op := range seatbeltReadOps {
					if ContainsGlobChars(normalized) {
						builder.addRule(buildFileSystemRegexRule("allow "+op, GlobToRegex(normalized), ""))
					} else {
						builder.addRule(
							fmt.Sprintf("(allow %s", op),
							fmt.Sprintf("  (subpath %s))", escapePath(normalized)),
						)
					}
				}
			}
		}
	} else {
		// Allow all reads by default
		builder.addRule("(allow file-read*)")
	}

	// In both modes, deny specific paths. denyRead takes precedence except
	// over the carve-outs emitted at the end.
	// IMPORTANT: On macOS Seatbelt, a specific operation allow (like file-read-data)
	// is NOT overridden by a wildcard deny (like file-read*). We must explicitly
	// deny the same specific operations that were allowed.
	ops := []string{"file-read*"}
	if defaultDenyRead {
		// In defaultDenyRead mode, we explicitly allowed these three classes.
		ops = append(ops, "file-read-data", "file-read-metadata", "file-read-xattr")
	}

	for _, pathPattern := range denyPaths {
		// Emit both /tmp and /private/tmp spellings: a deny emitted for only the
		// /tmp spelling never fires against the kernel-resolved /private/tmp
		// path, silently allowing reads the user denied.
		for _, normalized := range seatbeltReadSpellings(pathPattern) {
			addSeatbeltReadDenyRules(builder, normalized, ops, logTag)
		}
	}

	// Block file movement to prevent bypass
	generateMoveBlockingRules(builder, denyPaths, logTag)

	return append(builder.rules, generateReadCarveOutRules(newPathPolicy(allowPaths, denyPaths), ops, logTag)...)
}

// seatbeltReadOps are the operations that open a path for reading in
// defaultDenyRead mode, one rule each.
var seatbeltReadOps = []string{"file-read-data", "file-read-xattr"}

// seatbeltReadSpellings is seatbeltPathSpellings plus two spellings of a
// literal path: the one with its existing ancestors resolved when the path
// does not exist yet (the path pathPolicy reasons about), and the symlink
// itself when the entry is a link. Without the latter the link stays readable,
// so readlink still shows where the denied folder really is.
func seatbeltReadSpellings(pathPattern string) []string {
	spellings := seatbeltPathSpellings(pathPattern)
	if rule, glob, ok := newPathRule(pathPattern); ok && !glob {
		for _, spelling := range seatbeltRuleSpellings(rule) {
			if !slices.Contains(spellings, spelling) {
				spellings = append(spellings, spelling)
			}
		}
	}
	return spellings
}

func seatbeltRuleSpellings(rule pathRule) []string {
	paths := []string{rule.resolved}
	if rule.linkPath != "" {
		paths = append(paths, rule.linkPath)
	}
	return expandMacOSPathAliases(paths)
}

func addSeatbeltReadDenyRules(builder *seatbeltRuleBuilder, normalized string, ops []string, logTag string) {
	for _, op := range ops {
		if ContainsGlobChars(normalized) {
			regex := GlobToRegex(normalized)
			builder.addRule(buildFileSystemRegexRule("deny "+op, regex, logTag))
		} else {
			builder.addRule(
				fmt.Sprintf("(deny %s", op),
				fmt.Sprintf("  (subpath %s)", escapePath(normalized)),
				fmt.Sprintf("  (with message %q))", logTag),
			)
		}
	}
}

// carveOutStep is one entry of a carve-out section: a carve-out, or a literal
// deny nested inside one.
type carveOutStep struct {
	path  string
	carve *pathCarveOut
	deny  pathRule
}

// carveOutSteps orders carve-outs and the literal denies nested in them by
// path depth. Seatbelt applies the last matching rule, so a carve-out section
// comes after every plain deny: a carve-out overrides the shallower deny it
// sits in, and a deny nested inside a carve-out is emitted again after it.
func carveOutSteps(policy *pathPolicy) []carveOutStep {
	carveOuts := policy.carveOuts()
	var steps []carveOutStep
	for i := range carveOuts {
		steps = append(steps, carveOutStep{path: carveOuts[i].path, carve: &carveOuts[i]})
	}
	for _, deny := range policy.literalDenies {
		if slices.ContainsFunc(carveOuts, func(c pathCarveOut) bool { return pathContains(c.path, deny.resolved) }) {
			steps = append(steps, carveOutStep{path: deny.resolved, deny: deny})
		}
	}
	// Stable sort keeps a carve-out ahead of a deny of equal depth.
	slices.SortStableFunc(steps, func(a, b carveOutStep) int {
		return pathDepth(a.path) - pathDepth(b.path)
	})
	return steps
}

// addScopedGlobDenyRules denies op for the part of a glob that lies inside
// subpath.
func addScopedGlobDenyRules(builder *seatbeltRuleBuilder, ops []string, subpath, glob, logTag string) {
	regex := strings.ReplaceAll(GlobToRegex(glob), `"`, `\"`)
	for _, op := range ops {
		builder.addRule(
			fmt.Sprintf("(deny %s", op),
			fmt.Sprintf("  (require-all (subpath %s) (regex #\"%s\"))", escapePath(subpath), regex),
			fmt.Sprintf("  (with message %q))", logTag),
		)
	}
}

// generateReadCarveOutRules emits the rules that reopen literal allowRead
// paths inside denied areas (see carveOutSteps for the ordering). The
// operations are the ones the deny rules use, because a deny on a specific
// operation is only overridden by an allow on that same operation.
func generateReadCarveOutRules(policy *pathPolicy, ops []string, logTag string) []string {
	// A fresh builder: a nested deny must be repeated here even though the
	// same rule text already appears earlier in the profile.
	builder := newSeatbeltRuleBuilder()
	for _, s := range carveOutSteps(policy) {
		if s.carve == nil {
			for _, spelling := range seatbeltRuleSpellings(s.deny) {
				addSeatbeltReadDenyRules(builder, spelling, ops, logTag)
			}
			continue
		}

		spellings := expandMacOSPathAliases([]string{s.path})
		for _, spelling := range spellings {
			for _, op := range ops {
				builder.addRule(
					fmt.Sprintf("(allow %s", op),
					fmt.Sprintf("  (subpath %s))", escapePath(spelling)),
				)
			}
		}
		// The closed ancestors stay unlistable, but tools stat each path
		// component on the way to the reopened path.
		for _, ancestor := range expandMacOSPathAliases(s.carve.closedAncestors) {
			builder.addRule(
				"(allow file-read-metadata",
				fmt.Sprintf("  (literal %s))", escapePath(ancestor)),
			)
		}
		// Glob denies the carve-out does not reopen keep applying inside it.
		for _, spelling := range spellings {
			for _, glob := range expandMacOSPathAliases(s.carve.residualGlobs) {
				addScopedGlobDenyRules(builder, ops, spelling, glob, logTag)
			}
		}
	}
	return builder.rules
}

// generateWriteRules generates filesystem write rules for the sandbox profile.
// carveOutPaths are the allow entries that may reopen a denyWrite path: the
// user's allowWrite, without Fence's default write paths.
func generateWriteRules(allowPaths, carveOutPaths, denyPaths []string, allowGitConfig bool, workingDir, logTag string) []string {
	builder := newSeatbeltRuleBuilder()

	// Generate allow rules
	for _, pathPattern := range allowPaths {
		// Emit both /tmp and /private/tmp spellings so the allow matches the
		// kernel-resolved path (see seatbeltPathSpellings).
		for _, normalized := range seatbeltPathSpellings(pathPattern) {
			if ContainsGlobChars(normalized) {
				regex := GlobToRegex(normalized)
				builder.addRule(buildFileSystemRegexRule("allow file-write*", regex, logTag))
			} else {
				builder.addRule(
					"(allow file-write*",
					fmt.Sprintf("  (subpath %s)", escapePath(normalized)),
					fmt.Sprintf("  (with message %q))", logTag),
				)
			}
		}
	}

	// Combine user-specified and mandatory deny patterns
	cwd := ResolveSandboxWorkingDir(workingDir)
	mandatoryDeny := GetMandatoryDenyPatterns(cwd, allowGitConfig)
	allDenyPaths := make([]string, 0, len(denyPaths)+len(mandatoryDeny))
	allDenyPaths = append(allDenyPaths, denyPaths...)
	allDenyPaths = append(allDenyPaths, mandatoryDeny...)

	addSeatbeltWriteDenyRules(builder, allDenyPaths, logTag)

	// Block file movement
	generateMoveBlockingRules(builder, allDenyPaths, logTag)

	return append(builder.rules, generateWriteCarveOutRules(newPathPolicy(carveOutPaths, denyPaths), mandatoryDeny, logTag)...)
}

func addSeatbeltWriteDenyRules(builder *seatbeltRuleBuilder, pathPatterns []string, logTag string) {
	for _, pathPattern := range pathPatterns {
		// Emit both /tmp and /private/tmp spellings so the deny matches the
		// kernel-resolved path (see seatbeltPathSpellings).
		for _, normalized := range seatbeltPathSpellings(pathPattern) {
			if ContainsGlobChars(normalized) {
				regex := GlobToRegex(normalized)
				builder.addRule(buildFileSystemRegexRule("deny file-write*", regex, logTag))
			} else {
				builder.addRule(
					"(deny file-write*",
					fmt.Sprintf("  (subpath %s)", escapePath(normalized)),
					fmt.Sprintf("  (with message %q))", logTag),
				)
			}
		}
	}
}

// generateWriteCarveOutRules emits the rules that reopen literal allowWrite
// paths inside denyWrite areas (see carveOutSteps for the ordering). Each
// carve-out also gets file-write-unlink back, which the move-blocking rules of
// the covering deny took away; without it nothing inside could be deleted or
// renamed. The mandatory dangerous-path denies are repeated at the end, so a
// carve-out never reopens them.
func generateWriteCarveOutRules(policy *pathPolicy, mandatoryDeny []string, logTag string) []string {
	steps := carveOutSteps(policy)
	if len(steps) == 0 {
		return nil
	}

	ops := []string{"file-write*", "file-write-unlink"}
	builder := newSeatbeltRuleBuilder()
	for _, s := range steps {
		if s.carve == nil {
			nested := []string{s.deny.raw}
			addSeatbeltWriteDenyRules(builder, nested, logTag)
			generateMoveBlockingRules(builder, nested, logTag)
			continue
		}

		spellings := expandMacOSPathAliases([]string{s.path})
		for _, spelling := range spellings {
			for _, op := range ops {
				builder.addRule(
					fmt.Sprintf("(allow %s", op),
					fmt.Sprintf("  (subpath %s)", escapePath(spelling)),
					fmt.Sprintf("  (with message %q))", logTag),
				)
			}
		}
		for _, spelling := range spellings {
			for _, glob := range expandMacOSPathAliases(s.carve.residualGlobs) {
				addScopedGlobDenyRules(builder, ops, spelling, glob, logTag)
			}
		}
	}

	addSeatbeltWriteDenyRules(builder, mandatoryDeny, logTag)
	generateMoveBlockingRules(builder, mandatoryDeny, logTag)
	return builder.rules
}

// generateMoveBlockingRules generates rules to prevent file movement bypasses.
func generateMoveBlockingRules(builder *seatbeltRuleBuilder, pathPatterns []string, logTag string) {
	for _, pathPattern := range pathPatterns {
		// Emit both /tmp and /private/tmp spellings so unlink/move blocks match
		// the kernel-resolved path (see seatbeltPathSpellings).
		for _, normalized := range seatbeltPathSpellings(pathPattern) {
			if ContainsGlobChars(normalized) {
				regex := GlobToRegex(normalized)
				builder.addRule(buildFileSystemRegexRule("deny file-write-unlink", regex, logTag))

				// For globs, extract static prefix and block ancestor moves
				staticPrefix := strings.Split(normalized, "*")[0]
				if staticPrefix != "" && staticPrefix != "/" {
					baseDir := staticPrefix
					if strings.HasSuffix(baseDir, "/") {
						baseDir = baseDir[:len(baseDir)-1]
					} else {
						baseDir = filepath.Dir(staticPrefix)
					}

					builder.addRule(
						"(deny file-write-unlink",
						fmt.Sprintf("  (literal %s)", escapePath(baseDir)),
						fmt.Sprintf("  (with message %q))", logTag),
					)

					for _, ancestor := range getAncestorDirectories(baseDir) {
						builder.addRule(
							"(deny file-write-unlink",
							fmt.Sprintf("  (literal %s)", escapePath(ancestor)),
							fmt.Sprintf("  (with message %q))", logTag),
						)
					}
				}
			} else {
				builder.addRule(
					"(deny file-write-unlink",
					fmt.Sprintf("  (subpath %s)", escapePath(normalized)),
					fmt.Sprintf("  (with message %q))", logTag),
				)

				for _, ancestor := range getAncestorDirectories(normalized) {
					builder.addRule(
						"(deny file-write-unlink",
						fmt.Sprintf("  (literal %s)", escapePath(ancestor)),
						fmt.Sprintf("  (with message %q))", logTag),
					)
				}
			}
		}
	}
}

// GenerateSandboxProfile generates a complete macOS sandbox profile.
func GenerateSandboxProfile(params MacOSSandboxParams) string {
	logTag := "CMD64_" + EncodeSandboxedCommand(params.Command) + "_END" + sessionSuffix

	var profile strings.Builder

	// Header
	profile.WriteString("(version 1)\n")
	fmt.Fprintf(&profile, "(deny default (with message %q))\n\n", logTag)
	fmt.Fprintf(&profile, "; LogTag: %s\n\n", logTag)

	// Essential permissions - based on Chrome sandbox policy
	profile.WriteString(`; Essential permissions - based on Chrome sandbox policy
; Process permissions
(allow process-exec)
(allow process-fork)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow mach-priv-task-port (target same-sandbox))

; User preferences
(allow user-preference-read)

; Mach IPC - specific services only
(allow mach-lookup
  (global-name "com.apple.audio.systemsoundserver")
  (global-name "com.apple.distributed_notifications@Uv3")
  (global-name "com.apple.FontObjectsServer")
  (global-name "com.apple.fonts")
  (global-name "com.apple.logd")
  (global-name "com.apple.lsd.mapdb")
  (global-name "com.apple.PowerManagement.control")
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.trustd.agent")
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.opendirectoryd.membership")
  (global-name "com.apple.bsd.dirhelper")
  (global-name "com.apple.securityd.xpc")
  (global-name "com.apple.coreservices.launchservicesd")
  (global-name "com.apple.FSEvents")
  (global-name "com.apple.fseventsd")
  (global-name "com.apple.SystemConfiguration.configd")
  (global-name "com.apple.SystemConfiguration.DNSConfiguration")
)

; POSIX IPC
(allow ipc-posix-shm)
(allow ipc-posix-sem)

; IOKit
(allow iokit-open
  (iokit-registry-entry-class "IOSurfaceRootUserClient")
  (iokit-registry-entry-class "RootDomainUserClient")
  (iokit-user-client-class "IOSurfaceSendRight")
)
(allow iokit-get-properties)

; System socket for network info
(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))

; sysctl reads
(allow sysctl-read
  (sysctl-name "hw.activecpu")
  (sysctl-name "hw.busfrequency")
  (sysctl-name "hw.busfrequency_compat")
  (sysctl-name "hw.byteorder")
  (sysctl-name "hw.cacheconfig")
  (sysctl-name "hw.cachelinesize")
  (sysctl-name "hw.cachelinesize_compat")
  (sysctl-name "hw.cachesize")
  (sysctl-name "hw.cpu64bit_capable")
  (sysctl-name "hw.cpufamily")
  (sysctl-name "hw.cpufrequency")
  (sysctl-name "hw.cpufrequency_compat")
  (sysctl-name "hw.cpusubfamily")
  (sysctl-name "hw.cpusubtype")
  (sysctl-name "hw.cputype")
  (sysctl-name "hw.l1dcachesize")
  (sysctl-name "hw.l1dcachesize_compat")
  (sysctl-name "hw.l1icachesize")
  (sysctl-name "hw.l1icachesize_compat")
  (sysctl-name "hw.l2cachesize")
  (sysctl-name "hw.l2cachesize_compat")
  (sysctl-name "hw.l2settings")
  (sysctl-name "hw.l3cachesize")
  (sysctl-name "hw.l3cachesize_compat")
  (sysctl-name "hw.l3settings")
  (sysctl-name "hw.logicalcpu")
  (sysctl-name "hw.logicalcpu_max")
  (sysctl-name "hw.machine")
  (sysctl-name "hw.memsize")
  (sysctl-name "hw.model")
  (sysctl-name "hw.ncpu")
  (sysctl-name "hw.nperflevels")
  (sysctl-name "hw.packages")
  (sysctl-name "hw.pagesize")
  (sysctl-name "hw.pagesize_compat")
  (sysctl-name "hw.physicalcpu")
  (sysctl-name "hw.physicalcpu_max")
  (sysctl-name "hw.physmem")
  (sysctl-name "hw.product")
  (sysctl-name "hw.target")
  (sysctl-name "hw.tbfrequency")
  (sysctl-name "hw.tbfrequency_compat")
  (sysctl-name "hw.usermem")
  (sysctl-name "hw.vectorunit")
  (sysctl-name "kern.argmax")
  (sysctl-name "kern.bootargs")
  (sysctl-name "kern.boottime")
  (sysctl-name "kern.clockrate")
  (sysctl-name "kern.hostname")
  (sysctl-name "kern.hv_vmm_present")
  (sysctl-name "kern.iossupportversion")
  (sysctl-name "kern.ipc.maxsockbuf")
  (sysctl-name "kern.maxfiles")
  (sysctl-name "kern.maxfilesperproc")
  (sysctl-name "kern.maxproc")
  (sysctl-name "kern.maxvnodes")
  (sysctl-name "kern.memorystatus_level")
  (sysctl-name "kern.ngroups")
  (sysctl-name "kern.osproductversion")
  (sysctl-name "kern.osrelease")
  (sysctl-name "kern.ostype")
  (sysctl-name "kern.osvariant_status")
  (sysctl-name "kern.osversion")
  (sysctl-name "kern.safeboot")
  (sysctl-name "kern.saved_ids")
  (sysctl-name "kern.secure_kernel")
  (sysctl-name "kern.system_version_compat")
  (sysctl-name "kern.tcsm_available")
  (sysctl-name "kern.tcsm_enable")
  (sysctl-name "kern.usrstack64")
  (sysctl-name "kern.version")
  (sysctl-name "kern.waketime")
  (sysctl-name "kern.willshutdown")
  (sysctl-name "machdep.cpu.brand_string")
  (sysctl-name "machdep.ptrauth_enabled")
  (sysctl-name "machdep.virtual_address_size")
  (sysctl-name "security.mac.lockdown_mode_state")
  (sysctl-name "security.mac.sandbox.sentinel")
  (sysctl-name "sysctl.name2oid")
  (sysctl-name "sysctl.proc_cputype")
  (sysctl-name "sysctl.proc_native")
  (sysctl-name "vm.loadavg")
  (sysctl-name-prefix "hw.optional.")
  (sysctl-name-prefix "hw.optional.arm")
  (sysctl-name-prefix "hw.optional.arm.")
  (sysctl-name-prefix "hw.optional.armv8_")
  (sysctl-name-prefix "hw.perflevel")
  (sysctl-name-prefix "kern.monotonicclock")
  (sysctl-name-prefix "kern.proc.all")
  (sysctl-name-prefix "kern.proc.pgrp.")
  (sysctl-name-prefix "kern.proc.pid.")
  (sysctl-name-prefix "machdep.cpu.")
  (sysctl-name-prefix "net.routetable.")
  (sysctl-name-prefix "sysctl.oidfmt.")
)

; V8 thread calculations
(allow sysctl-write
  (sysctl-name "kern.tcsm_enable")
)

; Distributed notifications
(allow distributed-notification-post)

; Security server
(allow mach-lookup (global-name "com.apple.SecurityServer"))

; Device I/O
(allow file-ioctl (literal "/dev/null"))
(allow file-ioctl (literal "/dev/zero"))
(allow file-ioctl (literal "/dev/random"))
(allow file-ioctl (literal "/dev/urandom"))
(allow file-ioctl (literal "/dev/dtracehelper"))
(allow file-ioctl (literal "/dev/tty"))

; Allow ioctl on the inherited terminal (PTY slave). This is needed for
; isatty(), tcgetpgrp(), and tcsetpgrp() to work on the inherited stdin/
; stdout/stderr when they are connected to a terminal. This does not allow
; allocating new PTYs (that requires allowPty).
(allow file-ioctl (regex #"^/dev/ttys"))

(allow file-ioctl file-read-data file-write-data
  (require-all
    (literal "/dev/null")
    (vnode-type CHARACTER-DEVICE)
  )
)

`)

	report := reportModifier(params.ReportAllowed, logTag)
	if len(params.MachLookup) > 0 {
		profile.WriteString("; User-specified Mach lookup services\n")
		writeMachPermissionRules(&profile, "mach-lookup", params.MachLookup, report)
		profile.WriteString("\n")
	}
	if len(params.MachRegister) > 0 {
		profile.WriteString("; User-specified Mach register services\n")
		writeMachPermissionRules(&profile, "mach-register", params.MachRegister, report)
		profile.WriteString("\n")
	}
	if len(params.SysctlRead) > 0 {
		profile.WriteString("; User-specified readable sysctls\n")
		writeSysctlReadRules(&profile, params.SysctlRead, report)
		profile.WriteString("\n")
	}
	if len(params.SystemInfo) > 0 {
		profile.WriteString("; User-specified system information\n")
		writeSystemInfoRules(&profile, params.SystemInfo, report)
		profile.WriteString("\n")
	}

	if len(params.DeniedExecPaths) > 0 {
		profile.WriteString("; Runtime executable deny (applies to child processes)\n")
		for _, execPath := range params.DeniedExecPaths {
			profile.WriteString("(deny process-exec\n")
			fmt.Fprintf(&profile, "  (literal %s)\n", escapePath(execPath))
			fmt.Fprintf(&profile, "  (with message %q))\n", logTag)
		}
		profile.WriteString("\n")
	}

	// Network rules
	profile.WriteString("; Network\n")
	if !params.NeedsNetworkRestriction {
		profile.WriteString("(allow network*)\n")
	} else {
		if params.AllowLocalBinding {
			// Allow binding and inbound connections on localhost (for servers)
			profile.WriteString(`(allow network-bind (local ip "localhost:*"))
(allow network-inbound (local ip "localhost:*"))
`)
			// Process can make outbound connections to localhost. The filter
			// must be on the remote end: "local ip" names the socket's own
			// address, which an unbound outgoing socket also matches, so it
			// would allow connections to any destination.
			if params.AllowLocalOutbound && len(params.LocalOutboundPorts) == 0 {
				profile.WriteString(`(allow network-outbound (remote ip "localhost:*"))
`)
			}
		}

		for _, port := range params.LocalBindingPorts {
			fmt.Fprintf(&profile, `(allow network-bind (local ip "localhost:%[1]d"))
(allow network-inbound (local ip "localhost:%[1]d"))
(allow network-outbound (remote ip "localhost:%[1]d"))
`, port)
		}
		if params.AllowLocalOutbound {
			for _, port := range params.LocalOutboundPorts {
				fmt.Fprintf(&profile, "(allow network-outbound (remote ip \"localhost:%d\"))\n", port)
			}
		}

		if params.AllowAllUnixSockets {
			// Covers every Unix socket path, including fence's own TMPDIR.
			profile.WriteString("(allow network* (subpath \"/\"))\n")
		} else {
			// Fence redirects TMPDIR into its own directory (sandboxTMPDIR),
			// so sandboxed processes must be able to bind/connect Unix sockets
			// there. Emit literal paths: NormalizePath would collapse the
			// /tmp -> /private/tmp symlink when the dir already exists, and both
			// spellings are needed because resolution can fail when the dir does
			// not exist yet (see expandMacOSPathAliases).
			emitted := make(map[string]bool)
			for _, socketPath := range params.TMPDIRSocketPaths {
				rule := fmt.Sprintf("(allow network* (subpath %s))", escapePath(socketPath))
				if !emitted[rule] {
					emitted[rule] = true
					profile.WriteString(rule + "\n")
				}
			}
			for _, socketPath := range params.AllowUnixSockets {
				rule := fmt.Sprintf("(allow network* (subpath %s))", escapePath(NormalizePath(socketPath)))
				if !emitted[rule] {
					emitted[rule] = true
					profile.WriteString(rule + "\n")
				}
			}
		}

		if params.ExternalProxy {
			fmt.Fprintf(&profile, "(allow network-outbound (remote ip \"localhost:%d\"))\n", params.HTTPProxyPort)
		}

		if params.HTTPProxyPort > 0 && !params.ExternalProxy {
			fmt.Fprintf(&profile, "(allow network-bind (local ip \"localhost:%d\"))\n", params.HTTPProxyPort)
			fmt.Fprintf(&profile, "(allow network-inbound (local ip \"localhost:%d\"))\n", params.HTTPProxyPort)
			fmt.Fprintf(&profile, "(allow network-outbound (remote ip \"localhost:%d\"))\n", params.HTTPProxyPort)
		}

		if params.SOCKSProxyPort > 0 && !params.ExternalProxy {
			fmt.Fprintf(&profile, "(allow network-bind (local ip \"localhost:%d\"))\n", params.SOCKSProxyPort)
			fmt.Fprintf(&profile, "(allow network-inbound (local ip \"localhost:%d\"))\n", params.SOCKSProxyPort)
			fmt.Fprintf(&profile, "(allow network-outbound (remote ip \"localhost:%d\"))\n", params.SOCKSProxyPort)
		}
	}
	profile.WriteString("\n")

	// Read rules
	profile.WriteString("; File read\n")
	for _, rule := range generateReadRules(params.DefaultDenyRead, params.StrictDenyRead, params.ReadAllowPaths, params.ReadDenyPaths, logTag) {
		profile.WriteString(rule + "\n")
	}
	profile.WriteString("\n")

	// Write rules
	profile.WriteString("; File write\n")
	for _, rule := range generateWriteRules(params.WriteAllowPaths, params.WriteCarveOutPaths, params.WriteDenyPaths, params.AllowGitConfig, params.WorkingDirectory, logTag) {
		profile.WriteString(rule + "\n")
	}

	// PTY support
	if params.AllowPty {
		profile.WriteString(`
; Pseudo-terminal (pty) support
(allow pseudo-tty)
(allow file-ioctl
  (literal "/dev/ptmx")
  (regex #"^/dev/ttys")
)
(allow file-read* file-write*
  (literal "/dev/ptmx")
  (regex #"^/dev/ttys")
)
`)
	}

	return profile.String()
}

// WrapCommandMacOS wraps a command with macOS sandbox restrictions.
//
// The Seatbelt profile is written to a file (sandbox-exec -f): as an argument
// it counts against the system's limit on arguments plus environment
// (kern.argmax), which a profile with a few hundred path rules exceeds. The
// file's path is returned with the command; the caller removes it once the
// command has run.
func WrapCommandMacOS(cfg *config.Config, command string, workingDir string, httpPort, socksPort int, exposedPorts []int, exposedHostPaths []exposedHostPath, debug bool, shellMode string, shellLogin bool, externalProxy bool) (wrapped string, profileFile string, err error) {
	// In wildcard mode ("*"), still run the proxy for apps that respect
	// HTTP_PROXY, but allow direct connections for apps that don't.
	hasWildcardAllow := hasWildcardAllowedDomain(cfg)

	needsNetwork := len(cfg.Network.AllowedDomains) > 0 || len(cfg.Network.DeniedDomains) > 0

	// Build allow paths: default + configured
	allowPaths := append(GetDefaultWritePaths(), cfg.Filesystem.AllowWrite...)

	// Fold caller-registered host-exposed paths into the seatbelt allowlist.
	// On macOS the sandbox does not overmount any host path, so simply
	// granting read (or read+write) access to the allowlist is sufficient.
	//
	// Important: writable exposures must ALSO appear in the read allowlist.
	// In defaultDenyRead mode seatbelt's file-read-data and file-write*
	// operation classes are disjoint - a (allow file-write* …) rule does
	// NOT imply (allow file-read-data …), so a writable-only path would be
	// open(O_RDWR)-but-unreadable. This also matches the Linux half of the
	// API where --bind is inherently read+write.
	//
	// Existence is validated at wrap time rather than at ExposeHostPath
	// registration (TOCTOU: the path might exist at registration but be
	// deleted before sandbox launch). Missing paths are surfaced as a
	// warning unconditionally - silently dropping them would cause a
	// confusing downstream failure when the sandboxed process can't find
	// the file.
	readExposed := append([]string{}, cfg.Filesystem.AllowRead...)
	writeCarveOuts := append([]string{}, cfg.Filesystem.AllowWrite...)
	for _, ehp := range exposedHostPaths {
		if !fileExists(ehp.path) {
			fencelog.Printf("[fence:macos] ExposeHostPath: skipping %q (does not exist on host at sandbox-launch time)\n", ehp.path)
			continue
		}
		readExposed = append(readExposed, ehp.path)
		if ehp.writable {
			allowPaths = append(allowPaths, ehp.path)
			writeCarveOuts = append(writeCarveOuts, ehp.path)
		}
	}

	// Expand /tmp <-> /private/tmp for macOS symlink compatibility
	allowPaths = expandMacOSPathAliases(allowPaths)

	// Enable local binding if ports are exposed or if explicitly configured
	allowLocalBinding := cfg.Network.AllowLocalBinding || len(exposedPorts) > 0

	allowLocalOutbound := allowLocalBinding
	if cfg.Network.AllowLocalOutbound != nil {
		allowLocalOutbound = *cfg.Network.AllowLocalOutbound
	}

	// If wildcard allow, don't restrict network at sandbox level (allow direct connections).
	// Otherwise, restrict to localhost/proxy only (strict mode).
	needsNetworkRestriction := !hasWildcardAllow && (needsNetwork || len(cfg.Network.AllowedDomains) == 0)

	if debug && hasWildcardAllow {
		fencelog.Printf("[fence:macos] Wildcard allowedDomains detected - allowing direct network connections\n")
		fencelog.Printf("[fence:macos] Note: deniedDomains only enforced for apps that respect HTTP_PROXY\n")
	}

	shellPath, shellFlag, err := ResolveExecutionShell(shellMode, shellLogin)
	if err != nil {
		return "", "", err
	}

	deniedExecPaths, runtimeExecDenyDiagnostics := GetRuntimeDeniedExecutablePathsWithDiagnostics(cfg, debug)
	for _, msg := range runtimeExecDenyDiagnostics {
		fencelog.Printf("[fence:macos] %s\n", msg)
	}
	if resolvedShellPath, err := filepath.EvalSymlinks(shellPath); err == nil {
		deniedExecPaths = slices.DeleteFunc(deniedExecPaths, func(p string) bool {
			return p == shellPath || p == resolvedShellPath
		})
	} else {
		deniedExecPaths = slices.DeleteFunc(deniedExecPaths, func(p string) bool {
			return p == shellPath
		})
	}

	// The sandboxed command must not write where the profiles are kept: it
	// could change the profile of a launch that has not started yet.
	profileDir := macOSProfileDir()

	params := MacOSSandboxParams{
		Command:                 command,
		WorkingDirectory:        ResolveSandboxWorkingDir(workingDir),
		NeedsNetworkRestriction: needsNetworkRestriction,
		HTTPProxyPort:           httpPort,
		SOCKSProxyPort:          socksPort,
		ExternalProxy:           externalProxy,
		AllowUnixSockets:        cfg.Network.AllowUnixSockets,
		AllowAllUnixSockets:     cfg.Network.AllowAllUnixSockets,
		TMPDIRSocketPaths:       expandMacOSPathAliases([]string{sandboxTMPDIR}),
		AllowLocalBinding:       allowLocalBinding,
		AllowLocalOutbound:      allowLocalOutbound,
		LocalOutboundPorts:      cfg.Network.AllowLocalOutboundPorts,
		LocalBindingPorts:       cfg.Network.AllowLocalBindingPorts,
		MachLookup:              cfg.MacOS.Mach.Lookup,
		MachRegister:            cfg.MacOS.Mach.Register,
		SysctlRead:              cfg.MacOS.Sysctl.Read,
		SystemInfo:              cfg.MacOS.SystemInfo,
		ReportAllowed:           cfg.MacOS.ReportAllowed,
		DefaultDenyRead:         cfg.Filesystem.DefaultDenyRead,
		StrictDenyRead:          cfg.Filesystem.StrictDenyRead,
		ReadAllowPaths:          readExposed,
		ReadDenyPaths:           cfg.Filesystem.DenyRead,
		WriteAllowPaths:         allowPaths,
		WriteCarveOutPaths:      writeCarveOuts,
		WriteDenyPaths:          append(slices.Clone(cfg.Filesystem.DenyWrite), profileDir),
		DeniedExecPaths:         deniedExecPaths,
		AllowPty:                cfg.AllowPty,
		AllowGitConfig:          cfg.Filesystem.AllowGitConfig,
	}

	if debug && len(exposedPorts) > 0 {
		fencelog.Printf("[fence:macos] Enabling local binding for exposed ports: %v\n", exposedPorts)
	}
	if debug && len(exposedHostPaths) > 0 {
		for _, ehp := range exposedHostPaths {
			fencelog.Printf("[fence:macos] ExposeHostPath: %s (writable=%v)\n", ehp.path, ehp.writable)
		}
	}
	if debug && allowLocalBinding && !allowLocalOutbound {
		fencelog.Printf("[fence:macos] Blocking localhost outbound (AllowLocalOutbound=false)\n")
	}

	profile := GenerateSandboxProfile(params)

	profileFile, err = writeMacOSProfile(profileDir, profile)
	if err != nil {
		return "", "", err
	}

	proxyEnvs := GenerateProxyEnvVars(httpPort, socksPort)
	if externalProxy {
		// The caller sets the proxy variables: these would be on a command
		// line, with the credentials its proxy asks for.
		proxyEnvs = GenerateProxyEnvVars(0, 0)
	}

	// Build the command
	// env VAR1=val1 VAR2=val2 sandbox-exec -f profileFile shell -c 'command'
	var parts []string
	parts = append(parts, "env")
	parts = append(parts, proxyEnvs...)
	parts = append(parts, "sandbox-exec", "-f", profileFile, shellPath, shellFlag, command)

	return ShellQuote(parts), profileFile, nil
}
