package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fencesandbox/fence/internal/config"
)

// TestMacOS_WildcardAllowedDomainsRelaxesNetwork verifies that when allowedDomains
// contains "*", the macOS sandbox profile allows direct network connections.
func TestMacOS_WildcardAllowedDomainsRelaxesNetwork(t *testing.T) {
	tests := []struct {
		name                     string
		allowedDomains           []string
		wantNetworkRestricted    bool
		wantAllowNetworkOutbound bool
	}{
		{
			name:                     "no domains - network restricted",
			allowedDomains:           []string{},
			wantNetworkRestricted:    true,
			wantAllowNetworkOutbound: false,
		},
		{
			name:                     "specific domain - network restricted",
			allowedDomains:           []string{"api.openai.com"},
			wantNetworkRestricted:    true,
			wantAllowNetworkOutbound: false,
		},
		{
			name:                     "wildcard domain - network unrestricted",
			allowedDomains:           []string{"*"},
			wantNetworkRestricted:    false,
			wantAllowNetworkOutbound: true,
		},
		{
			name:                     "wildcard with specific domains - network unrestricted",
			allowedDomains:           []string{"api.openai.com", "*"},
			wantNetworkRestricted:    false,
			wantAllowNetworkOutbound: true,
		},
		{
			name:                     "wildcard subdomain pattern - network restricted",
			allowedDomains:           []string{"*.openai.com"},
			wantNetworkRestricted:    true,
			wantAllowNetworkOutbound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{
				Network: config.NetworkConfig{
					AllowedDomains: tt.allowedDomains,
				},
				Filesystem: config.FilesystemConfig{
					AllowWrite: []string{"/tmp/test"},
				},
			}

			// Generate the sandbox profile parameters
			params := buildMacOSParamsForTest(cfg)

			if params.NeedsNetworkRestriction != tt.wantNetworkRestricted {
				t.Errorf("NeedsNetworkRestriction = %v, want %v",
					params.NeedsNetworkRestriction, tt.wantNetworkRestricted)
			}

			// Generate the actual profile and check its contents
			profile := GenerateSandboxProfile(params)

			// When network is unrestricted, profile should allow network* (all network ops)
			if tt.wantAllowNetworkOutbound {
				if !strings.Contains(profile, "(allow network*)") {
					t.Errorf("expected unrestricted network profile to contain '(allow network*)', got:\n%s", profile)
				}
			} else {
				// When network is restricted, profile should NOT have blanket allow
				if strings.Contains(profile, "(allow network*)") {
					t.Errorf("expected restricted network profile to NOT contain blanket '(allow network*)'")
				}
			}
		})
	}
}

// wrapCommandMacOSForTest wraps a command with WrapCommandMacOS and returns the
// text of the profile file the wrapped command names. The file is removed with
// the test.
func wrapCommandMacOSForTest(t *testing.T, cfg *config.Config, command, workingDir string, httpPort, socksPort int, exposedPorts []int, exposedHostPaths []exposedHostPath) string {
	t.Helper()
	_, profileFile, err := WrapCommandMacOS(cfg, command, workingDir, httpPort, socksPort, exposedPorts, exposedHostPaths, false, ShellModeDefault, false, false)
	if err != nil {
		t.Fatalf("WrapCommandMacOS: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(profileFile) })
	data, err := os.ReadFile(profileFile) //nolint:gosec // path returned by WrapCommandMacOS
	if err != nil {
		t.Fatalf("read profile file: %v", err)
	}
	return string(data)
}

// stubDarwinUserTempDir makes dir the per-user temporary folder Fence finds,
// and clears TMPDIR as a second source of it.
func stubDarwinUserTempDir(t *testing.T, dir string) {
	t.Helper()
	original := darwinUserTempDir
	darwinUserTempDir = func() string { return dir }
	t.Cleanup(func() { darwinUserTempDir = original })
	t.Setenv("TMPDIR", "")
}

// buildMacOSParamsForTest is a helper to build MacOSSandboxParams from config,
// replicating the logic in WrapCommandMacOS for testing.
func buildMacOSParamsForTest(cfg *config.Config) MacOSSandboxParams {
	hasWildcardAllow := false
	for _, d := range cfg.Network.AllowedDomains {
		if d == "*" {
			hasWildcardAllow = true
			break
		}
	}

	needsNetwork := len(cfg.Network.AllowedDomains) > 0 || len(cfg.Network.DeniedDomains) > 0
	allowPaths := append(GetDefaultWritePaths(), cfg.Filesystem.AllowWrite...)
	allowLocalBinding := cfg.Network.AllowLocalBinding
	allowLocalOutbound := allowLocalBinding
	if cfg.Network.AllowLocalOutbound != nil {
		allowLocalOutbound = *cfg.Network.AllowLocalOutbound
	}

	needsNetworkRestriction := !hasWildcardAllow && (needsNetwork || len(cfg.Network.AllowedDomains) == 0)

	return MacOSSandboxParams{
		Command:                 "echo test",
		NeedsNetworkRestriction: needsNetworkRestriction,
		HTTPProxyPort:           8080,
		SOCKSProxyPort:          1080,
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
		ReadAllowPaths:          cfg.Filesystem.AllowRead,
		ReadDenyPaths:           cfg.Filesystem.DenyRead,
		WriteAllowPaths:         allowPaths,
		WriteCarveOutPaths:      cfg.Filesystem.AllowWrite,
		WriteDenyPaths:          cfg.Filesystem.DenyWrite,
		AllowPty:                cfg.AllowPty,
		AllowGitConfig:          cfg.Filesystem.AllowGitConfig,
	}
}

func TestMacOS_MachLookupRules(t *testing.T) {
	tests := []struct {
		name         string
		lookup       []string
		wantContains []string
	}{
		{
			name:   "exact mach lookup",
			lookup: []string{"com.apple.CoreSimulator.CoreSimulatorService"},
			wantContains: []string{
				`(allow mach-lookup (global-name "com.apple.CoreSimulator.CoreSimulatorService"))`,
				`(allow mach-lookup (xpc-service-name "com.apple.CoreSimulator.CoreSimulatorService"))`,
			},
		},
		{
			name:   "wildcard mach lookup",
			lookup: []string{"org.chromium.*"},
			wantContains: []string{
				`(allow mach-lookup (global-name-regex #"^org\.chromium\."))`,
				`(allow mach-lookup (xpc-service-name-prefix "org.chromium."))`,
			},
		},
		{
			name:         "allow all mach lookup",
			lookup:       []string{"*"},
			wantContains: []string{`(allow mach-lookup)`},
		},
		{
			name:   "mixed exact and wildcard",
			lookup: []string{"com.apple.SecurityServer", "com.apple.*"},
			wantContains: []string{
				`(allow mach-lookup (global-name "com.apple.SecurityServer"))`,
				`(allow mach-lookup (global-name-regex #"^com\.apple\."))`,
			},
		},
		{
			name:         "wildcard with star takes precedence",
			lookup:       []string{"com.apple.*", "*"},
			wantContains: []string{`(allow mach-lookup)`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := MacOSSandboxParams{
				Command:    "echo test",
				MachLookup: tt.lookup,
			}

			profile := GenerateSandboxProfile(params)
			for _, want := range tt.wantContains {
				if !strings.Contains(profile, want) {
					t.Fatalf("profile should contain %q, got:\n%s", want, profile)
				}
			}
		})
	}
}

func TestMacOS_DefaultMachLookupAllowsDNSConfiguration(t *testing.T) {
	profile := GenerateSandboxProfile(MacOSSandboxParams{
		Command: "node -e 'require(\"node:dns\").lookup(\"example.com\", () => {})'",
	})

	want := `(global-name "com.apple.SystemConfiguration.DNSConfiguration")`
	if !strings.Contains(profile, want) {
		t.Fatalf("default profile should allow DNS configuration lookup %q, got:\n%s", want, profile)
	}
}

// A keychain write names its temporary file from this sysctl: without it
// `security add-generic-password` fails with "Operation not permitted".
func TestMacOS_DefaultSysctlAllowsKeychainWrite(t *testing.T) {
	profile := GenerateSandboxProfile(MacOSSandboxParams{
		Command: "security add-generic-password -U -a a -s s -w x",
	})

	want := `(sysctl-name "security.mac.sandbox.sentinel")`
	if !strings.Contains(profile, want) {
		t.Fatalf("default profile should allow reading %q, got:\n%s", want, profile)
	}
}

// The kinds of system information listed are allowed by kind, or all of
// them with "*"; the profile refuses system-info otherwise (deny default).
func TestMacOS_SystemInfoRules(t *testing.T) {
	for _, tt := range []struct {
		name            string
		kinds           []string
		wantContains    []string
		wantNotContains []string
	}{
		{"one kind", []string{"vfs.disk-space"}, []string{`(allow system-info (info-type "vfs.disk-space"))`}, []string{"(allow system-info)\n"}},
		{"all, whatever else is listed", []string{"vfs.disk-space", "*"}, []string{"(allow system-info)\n"}, []string{"info-type"}},
		{"none", nil, nil, []string{"allow system-info"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			profile := GenerateSandboxProfile(MacOSSandboxParams{Command: "true", SystemInfo: tt.kinds})
			for _, want := range tt.wantContains {
				if !strings.Contains(profile, want) {
					t.Errorf("profile should contain %q", want)
				}
			}
			for _, not := range tt.wantNotContains {
				if strings.Contains(profile, not) {
					t.Errorf("profile should not contain %q", not)
				}
			}
		})
	}
}

// With ReportAllowed the wildcard rules of the macOS settings end with
// (with report) and the profile's tag; a rule for one name does not, and
// nothing is reported without the option.
func TestMacOS_ReportAllowed(t *testing.T) {
	params := MacOSSandboxParams{
		Command:      "true",
		MachLookup:   []string{"com.apple.audio.*", "com.apple.pasteboard.1"},
		MachRegister: []string{"org.chromium.*"},
		SysctlRead:   []string{"net.inet.*", "kern.hostid"},
		SystemInfo:   []string{"vfs.disk-space"},
	}
	if profile := GenerateSandboxProfile(params); strings.Contains(profile, "with report") {
		t.Errorf("a rule reports without the option:\n%s", profile)
	}

	tag := "CMD64_" + EncodeSandboxedCommand("true") + "_END" + sessionSuffix
	report := fmt.Sprintf(` (with report) (with message %q))`, tag)
	params.ReportAllowed = true
	profile := GenerateSandboxProfile(params)
	for _, want := range []string{
		`(allow mach-lookup (global-name-regex #"^com\.apple\.audio\.")` + report,
		`(allow mach-lookup (xpc-service-name-prefix "com.apple.audio.")` + report,
		`(allow mach-register (global-name-regex #"^org\.chromium\.")` + report,
		`(allow sysctl-read (sysctl-name-prefix "net.inet.")` + report,
		`(allow mach-lookup (global-name "com.apple.pasteboard.1"))`,
		`(allow mach-lookup (xpc-service-name "com.apple.pasteboard.1"))`,
		`(allow sysctl-read (sysctl-name "kern.hostid"))`,
		`(allow system-info (info-type "vfs.disk-space"))`,
	} {
		if !strings.Contains(profile, want+"\n") {
			t.Errorf("profile should contain %q", want)
		}
	}
	if got := strings.Count(profile, "with report"); got != 4 {
		t.Errorf("%d rules report, want the 4 with a wildcard", got)
	}

	params.MachLookup, params.MachRegister, params.SysctlRead, params.SystemInfo = []string{"*"}, []string{"*"}, []string{"*"}, []string{"*"}
	profile = GenerateSandboxProfile(params)
	for _, operation := range []string{"mach-lookup", "mach-register", "sysctl-read", "system-info"} {
		if want := "(allow " + operation + report + "\n"; !strings.Contains(profile, want) {
			t.Errorf("profile should contain %q", want)
		}
	}
}

func TestMacOS_SysctlReadRules(t *testing.T) {
	tests := []struct {
		name            string
		read            []string
		wantContains    []string
		wantNotContains []string
	}{
		{
			name:         "exact name",
			read:         []string{"kern.hostid"},
			wantContains: []string{`(allow sysctl-read (sysctl-name "kern.hostid"))`},
		},
		{
			name:         "prefix",
			read:         []string{"net.inet.*"},
			wantContains: []string{`(allow sysctl-read (sysctl-name-prefix "net.inet."))`},
		},
		{
			name:            "all, whatever else is listed",
			read:            []string{"kern.hostid", "*"},
			wantContains:    []string{"(allow sysctl-read)\n"},
			wantNotContains: []string{`(sysctl-name "kern.hostid")`},
		},
		{
			name:            "none",
			wantNotContains: []string{"User-specified readable sysctls"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := GenerateSandboxProfile(MacOSSandboxParams{Command: "true", SysctlRead: tt.read})
			for _, want := range tt.wantContains {
				if !strings.Contains(profile, want) {
					t.Errorf("profile should contain %q", want)
				}
			}
			for _, not := range tt.wantNotContains {
				if strings.Contains(profile, not) {
					t.Errorf("profile should not contain %q", not)
				}
			}
		})
	}
}

func TestMacOS_MachRegisterRules(t *testing.T) {
	tests := []struct {
		name         string
		register     []string
		wantContains []string
	}{
		{
			name:         "exact mach register",
			register:     []string{"org.chromium.Chromium.MachPortRendezvousServer"},
			wantContains: []string{`(allow mach-register (global-name "org.chromium.Chromium.MachPortRendezvousServer"))`},
		},
		{
			name:         "wildcard mach register",
			register:     []string{"org.chromium.*"},
			wantContains: []string{`(allow mach-register (global-name-regex #"^org\.chromium\."))`},
		},
		{
			name:         "allow all mach register",
			register:     []string{"*"},
			wantContains: []string{`(allow mach-register)`},
		},
		{
			name:     "mixed exact and wildcard",
			register: []string{"md.obsidian.MachPortRendezvousServer", "md.obsidian.*"},
			wantContains: []string{
				`(allow mach-register (global-name "md.obsidian.MachPortRendezvousServer"))`,
				`(allow mach-register (global-name-regex #"^md\.obsidian\."))`,
			},
		},
		{
			name:         "wildcard with star takes precedence",
			register:     []string{"md.obsidian.*", "*"},
			wantContains: []string{`(allow mach-register)`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := MacOSSandboxParams{
				Command:      "echo test",
				MachRegister: tt.register,
			}

			profile := GenerateSandboxProfile(params)
			for _, want := range tt.wantContains {
				if !strings.Contains(profile, want) {
					t.Fatalf("profile should contain %q, got:\n%s", want, profile)
				}
			}
		})
	}
}

// machRegexLineRE extracts the raw regex body from a line shaped like:
//
//	(allow mach-<op> (global-name-regex #"<pattern>"))
//
// The #"..." form in SBPL is a raw regex literal: backslashes are passed
// through verbatim to the regex engine, with the sole exception that \" is
// an escaped closing quote (so the literal can contain a double-quote).
var machRegexLineRE = regexp.MustCompile(`\(allow mach-(?:lookup|register) \(global-name-regex #"((?:[^"\\]|\\.)*)"\)\)`)

// extractMachRegexes parses a generated SBPL profile and returns the list of
// regex patterns emitted for (global-name-regex #"...") rules, in order.
// The returned patterns are the actual regex strings (with \" unescaped) that
// the regex engine would see.
func extractMachRegexes(t *testing.T, profile string) []string {
	t.Helper()
	var patterns []string
	for _, m := range machRegexLineRE.FindAllStringSubmatch(profile, -1) {
		// Only \" is an SBPL-level escape inside #"..."; every other
		// backslash is literal input to the regex engine.
		patterns = append(patterns, strings.ReplaceAll(m[1], `\"`, `"`))
	}
	return patterns
}

// TestMacOS_MachWildcardRegexSemantics verifies that wildcard mach patterns
// emit regexes that actually match intended service names and reject unrelated
// ones. This catches the class of bug where the emitted rule parses fine but
// the regex pattern is subtly wrong (e.g., double-escaped backslashes turning
// `\.` into `\\.` which means "literal-backslash + any-char" in SBPL regex).
func TestMacOS_MachWildcardRegexSemantics(t *testing.T) {
	tests := []struct {
		name           string
		lookup         []string
		register       []string
		shouldMatch    []string
		shouldNotMatch []string
	}{
		{
			name:           "com.apple wildcard lookup",
			lookup:         []string{"com.apple.*"},
			shouldMatch:    []string{"com.apple.diagnosticd", "com.apple.fonts", "com.apple."},
			shouldNotMatch: []string{"com.other.thing", "zzcom.apple.x", "comxapplex"},
		},
		{
			name:           "md.obsidian wildcard register",
			register:       []string{"md.obsidian.*"},
			shouldMatch:    []string{"md.obsidian.MachPortRendezvousServer", "md.obsidian.helper"},
			shouldNotMatch: []string{"md.other.thing", "mdxobsidianxfoo", "com.apple.foo"},
		},
		{
			name:           "multi-segment prefix",
			lookup:         []string{"com.apple.security.*"},
			shouldMatch:    []string{"com.apple.security.cryptoTokenKit", "com.apple.security.agent"},
			shouldNotMatch: []string{"com.apple.Security.Agent", "com.apple.securityd", "com.apple.other"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := GenerateSandboxProfile(MacOSSandboxParams{
				Command:      "echo test",
				MachLookup:   tt.lookup,
				MachRegister: tt.register,
			})

			patterns := extractMachRegexes(t, profile)
			if len(patterns) == 0 {
				t.Fatalf("no global-name-regex rules emitted in profile:\n%s", profile)
			}

			for _, pat := range patterns {
				re, err := regexp.Compile(pat)
				if err != nil {
					t.Fatalf("emitted regex %q does not compile: %v", pat, err)
				}

				for _, name := range tt.shouldMatch {
					if !re.MatchString(name) {
						t.Errorf("regex %q should match service name %q (profile excerpt: %s)", pat, name, pat)
					}
				}
				for _, name := range tt.shouldNotMatch {
					if re.MatchString(name) {
						t.Errorf("regex %q should NOT match service name %q", pat, name)
					}
				}
			}
		})
	}
}

// TestMacOS_MachWildcardRegexWithStrangeChars verifies that service name
// patterns containing regex metacharacters are escaped correctly in the
// emitted SBPL. This protects against user-supplied patterns like
// "com.foo+bar.*" silently over-matching.
func TestMacOS_MachWildcardRegexMetacharsEscaped(t *testing.T) {
	profile := GenerateSandboxProfile(MacOSSandboxParams{
		Command:    "echo test",
		MachLookup: []string{"com.foo+bar.*"},
	})

	patterns := extractMachRegexes(t, profile)
	if len(patterns) != 1 {
		t.Fatalf("expected exactly one regex, got %d: %v", len(patterns), patterns)
	}

	re, err := regexp.Compile(patterns[0])
	if err != nil {
		t.Fatalf("emitted regex %q does not compile: %v", patterns[0], err)
	}

	// Literal "+" must be required, not treated as "one or more of o".
	if !re.MatchString("com.foo+bar.baz") {
		t.Errorf("regex %q should match %q", patterns[0], "com.foo+bar.baz")
	}
	if re.MatchString("com.foobar.baz") {
		t.Errorf("regex %q should NOT match %q (plus was not escaped)", patterns[0], "com.foobar.baz")
	}
}

// TestMacOS_ProfileNetworkSection verifies the network section of generated profiles.
func TestMacOS_ProfileNetworkSection(t *testing.T) {
	tests := []struct {
		name           string
		restricted     bool
		wantContains   []string
		wantNotContain []string
	}{
		{
			name:       "unrestricted network allows all",
			restricted: false,
			wantContains: []string{
				"(allow network*)", // Blanket allow all network operations
			},
			wantNotContain: []string{},
		},
		{
			name:       "restricted network does not allow all",
			restricted: true,
			wantContains: []string{
				"; Network", // Should have network section
			},
			wantNotContain: []string{
				"(allow network*)", // Should NOT have blanket allow
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := MacOSSandboxParams{
				Command:                 "echo test",
				NeedsNetworkRestriction: tt.restricted,
				HTTPProxyPort:           8080,
				SOCKSProxyPort:          1080,
			}

			profile := GenerateSandboxProfile(params)

			for _, want := range tt.wantContains {
				if !strings.Contains(profile, want) {
					t.Errorf("profile should contain %q, got:\n%s", want, profile)
				}
			}

			for _, notWant := range tt.wantNotContain {
				if strings.Contains(profile, notWant) {
					t.Errorf("profile should NOT contain %q", notWant)
				}
			}
		})
	}
}

// TestMacOS_TMPDIRSocketPathsInProfile verifies that the profile permits Unix socket
// bind/connect under fence's own TMPDIR (/tmp/fence + /private/tmp/fence mirror)
// when network is restricted. Fence redirects TMPDIR into this directory, so
// sockets there must work without user config.
func TestMacOS_TMPDIRSocketPathsInProfile(t *testing.T) {
	tmpdirRules := []string{
		`(allow network* (subpath "/tmp/fence"))`,
		`(allow network* (subpath "/private/tmp/fence"))`,
	}

	// socketRule mirrors the prod emission: NormalizePath then escapePath. The
	// expectation must be computed the same way because NormalizePath resolves
	// symlinks when the path exists — e.g. on Linux CI /var/run/docker.sock
	// resolves to /run/docker.sock (the GH runner has a real socket there), so
	// a hardcoded "/var/run/docker.sock" expectation is platform-dependent.
	socketRule := func(path string) string {
		return fmt.Sprintf("(allow network* (subpath %s))", escapePath(NormalizePath(path)))
	}

	tests := []struct {
		name             string
		restricted       bool
		allowAllSockets  bool
		tmpdirPaths      []string
		allowUnixSockets []string
		wantContains     []string
		wantNotContain   []string
	}{
		{
			name:           "restricted grants fence TMPDIR sockets",
			restricted:     true,
			tmpdirPaths:    []string{"/tmp/fence", "/private/tmp/fence"},
			wantContains:   tmpdirRules,
			wantNotContain: []string{"(allow network*)"},
		},
		{
			name:           "relaxed network has no TMPDIR socket rules",
			restricted:     false,
			tmpdirPaths:    []string{"/tmp/fence", "/private/tmp/fence"},
			wantContains:   []string{"(allow network*)"},
			wantNotContain: tmpdirRules,
		},
		{
			name:            "allowAllUnixSockets supersedes TMPDIR rules",
			restricted:      true,
			allowAllSockets: true,
			tmpdirPaths:     []string{"/tmp/fence", "/private/tmp/fence"},
			wantContains:    []string{`(allow network* (subpath "/"))`},
			wantNotContain:  tmpdirRules,
		},
		{
			name:             "empty TMPDIR paths keeps prior behavior",
			restricted:       true,
			allowUnixSockets: []string{"/var/run/docker.sock"},
			wantContains:     []string{socketRule("/var/run/docker.sock")},
			wantNotContain:   tmpdirRules,
		},
		{
			name:         "dedupes exact duplicate TMPDIR rules",
			restricted:   true,
			tmpdirPaths:  []string{"/tmp/fence", "/tmp/fence"},
			wantContains: []string{`(allow network* (subpath "/tmp/fence"))`},
		},
		{
			name:             "TMPDIR and allowUnixSockets rules coexist",
			restricted:       true,
			tmpdirPaths:      []string{"/tmp/fence", "/private/tmp/fence"},
			allowUnixSockets: []string{"/var/run/docker.sock"},
			wantContains:     append(append([]string{}, tmpdirRules...), socketRule("/var/run/docker.sock")),
			wantNotContain:   []string{"(allow network*)"},
		},
		{
			// A user path that normalizes onto a TMPDIR path must collapse to a
			// single rule: on macOS NormalizePath("/tmp/fence") resolves the
			// /tmp symlink to /private/tmp/fence (when it exists), on Linux it
			// stays /tmp/fence — either way the emitted rule duplicates one the
			// TMPDIR list already produced, and dedup must drop it.
			name:             "dedupes allowUnixSockets overlap with TMPDIR paths",
			restricted:       true,
			tmpdirPaths:      []string{"/tmp/fence", "/private/tmp/fence"},
			allowUnixSockets: []string{"/tmp/fence"},
			wantContains:     tmpdirRules,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := MacOSSandboxParams{
				Command:                 "echo test",
				NeedsNetworkRestriction: tt.restricted,
				HTTPProxyPort:           8080,
				SOCKSProxyPort:          1080,
				TMPDIRSocketPaths:       tt.tmpdirPaths,
				AllowUnixSockets:        tt.allowUnixSockets,
				AllowAllUnixSockets:     tt.allowAllSockets,
			}

			profile := GenerateSandboxProfile(params)

			for _, want := range tt.wantContains {
				if strings.Count(profile, want) != 1 {
					t.Errorf("profile should contain %q exactly once, got:\n%s", want, profile)
				}
			}
			for _, notWant := range tt.wantNotContain {
				if strings.Contains(profile, notWant) {
					t.Errorf("profile should NOT contain %q:\n%s", notWant, profile)
				}
			}
		})
	}
}

// TestMacOS_TMPCanonicalizationInPathRules verifies that /tmp-prefixed read and
// write path rules are emitted in BOTH the /tmp and /private/tmp spellings.
// On macOS /tmp is a symlink to /private/tmp and seatbelt matches the
// kernel-resolved path, so a rule with only the /tmp spelling is a silent no-op:
// a denyRead glob under /tmp never denies, an allowWrite glob never allows.
// NormalizePath skips EvalSymlinks for globs (and missing literals), so the
// mirror must be added by string logic — exactly what expandMacOSPathAliases does.
func TestMacOS_TMPCanonicalizationInPathRules(t *testing.T) {
	profile := func(mut func(p *MacOSSandboxParams)) string {
		p := MacOSSandboxParams{
			Command:                 "echo test",
			NeedsNetworkRestriction: true,
			HTTPProxyPort:           8080,
			SOCKSProxyPort:          1080,
		}
		mut(&p)
		return GenerateSandboxProfile(p)
	}

	assertRegexRule := func(t *testing.T, prof, op, pattern string) {
		t.Helper()
		// Mirror buildFileSystemRegexRule exactly: it renders `(op\n  (regex
		// #"..."))` escaping only double quotes — NOT backslashes. %q would
		// double-escape regex metachars like `\.` and never match.
		regex := GlobToRegex(pattern)
		want := fmt.Sprintf("(%s\n  (regex #\"%s\")", op, strings.ReplaceAll(regex, `"`, `\"`))
		if strings.Count(prof, want) != 1 {
			t.Errorf("expected %q exactly once in profile:\n%s", want, prof)
		}
	}

	t.Run("denyRead glob under /tmp emits both spellings", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) { p.ReadDenyPaths = []string{"/tmp/fence-df/**"} })
		assertRegexRule(t, prof, "deny file-read*", "/tmp/fence-df/**")
		assertRegexRule(t, prof, "deny file-read*", "/private/tmp/fence-df/**")
	})

	t.Run("denyRead glob under /tmp in defaultDenyRead mode", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) {
			p.DefaultDenyRead = true
			p.ReadDenyPaths = []string{"/tmp/fence-df/**"}
		})
		// defaultDenyRead additionally denies file-read-data and file-read-metadata.
		assertRegexRule(t, prof, "deny file-read-data", "/tmp/fence-df/**")
		assertRegexRule(t, prof, "deny file-read-data", "/private/tmp/fence-df/**")
	})

	t.Run("allowRead glob under /tmp emits both spellings", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) {
			p.DefaultDenyRead = true
			p.ReadAllowPaths = []string{"/tmp/fence-df/**"}
		})
		assertRegexRule(t, prof, "allow file-read-data", "/tmp/fence-df/**")
		assertRegexRule(t, prof, "allow file-read-data", "/private/tmp/fence-df/**")
	})

	t.Run("denyWrite glob under /tmp emits both spellings", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) { p.WriteDenyPaths = []string{"/tmp/fence-df/**"} })
		assertRegexRule(t, prof, "deny file-write*", "/tmp/fence-df/**")
		assertRegexRule(t, prof, "deny file-write*", "/private/tmp/fence-df/**")
	})

	t.Run("allowWrite glob under /tmp emits both spellings", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) { p.WriteAllowPaths = []string{"/tmp/fence-df/**"} })
		assertRegexRule(t, prof, "allow file-write*", "/tmp/fence-df/**")
		assertRegexRule(t, prof, "allow file-write*", "/private/tmp/fence-df/**")
	})

	t.Run("literal deny under /tmp emits both subpath spellings", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) { p.ReadDenyPaths = []string{"/tmp/fence-df"} })
		for _, want := range []string{
			`(deny file-read*`,
			`  (subpath "/tmp/fence-df")`,
			`  (subpath "/private/tmp/fence-df")`,
		} {
			if !strings.Contains(prof, want) {
				t.Errorf("expected %q in profile:\n%s", want, prof)
			}
		}
	})

	t.Run("move-blocking unlink rules cover both spellings", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) { p.WriteDenyPaths = []string{"/tmp/fence-df/**"} })
		assertRegexRule(t, prof, "deny file-write-unlink", "/tmp/fence-df/**")
		assertRegexRule(t, prof, "deny file-write-unlink", "/private/tmp/fence-df/**")
		for _, want := range []string{
			`(literal "/tmp/fence-df")`,
			`(literal "/private/tmp/fence-df")`,
		} {
			if !strings.Contains(prof, want) {
				t.Errorf("expected %q in profile (move-block base dir):\n%s", want, prof)
			}
		}
	})

	t.Run("non-tmp paths stay single-spelling", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) { p.ReadDenyPaths = []string{"/home/user/secret/**"} })
		assertRegexRule(t, prof, "deny file-read*", "/home/user/secret/**")
		if strings.Contains(prof, "private/tmp") {
			t.Errorf("non-tmp deny leaked a /private/tmp variant:\n%s", prof)
		}
	})

	t.Run("denyRead glob under /var emits both spellings", func(t *testing.T) {
		// macOS aliases /var -> /private/var (real TMPDIR is /var/folders/...),
		// so /var-prefixed globs need the same dual-spelling treatment as /tmp.
		prof := profile(func(p *MacOSSandboxParams) { p.ReadDenyPaths = []string{"/var/folders/fence/**"} })
		assertRegexRule(t, prof, "deny file-read*", "/var/folders/fence/**")
		assertRegexRule(t, prof, "deny file-read*", "/private/var/folders/fence/**")
	})

	t.Run("denyRead glob under /etc emits both spellings", func(t *testing.T) {
		prof := profile(func(p *MacOSSandboxParams) { p.ReadDenyPaths = []string{"/etc/fence/**"} })
		assertRegexRule(t, prof, "deny file-read*", "/etc/fence/**")
		assertRegexRule(t, prof, "deny file-read*", "/private/etc/fence/**")
	})
}

// TestWrapCommandMacOS_AllowsUnixSocketsUnderOwnTMPDIR verifies the full wrap path:
// WrapCommandMacOS populates TMPDIRSocketPaths from sandboxTMPDIR (+ /private/tmp
// mirror), so the wrapped sandbox-exec profile permits AF_UNIX bind/connect under
// the TMPDIR fence redirects processes into.
func TestWrapCommandMacOS_AllowsUnixSocketsUnderOwnTMPDIR(t *testing.T) {
	cfg := &config.Config{}
	cmd := wrapCommandMacOSForTest(t, cfg, "true", "", 0, 0, nil, nil)

	for _, rule := range []string{
		`(allow network* (subpath "/tmp/fence"))`,
		`(allow network* (subpath "/private/tmp/fence"))`,
	} {
		if !strings.Contains(cmd, rule) {
			t.Errorf("wrapped command should contain %q (TMPDIR redirected into fence dir; sockets must be bindable there):\n%s", rule, cmd)
		}
	}
}

// TestWrapCommandMacOS_AllowAllUnixSocketsSkipsTMPDIRRules verifies the wrap path
// scoping: when AllowAllUnixSockets is set, the profile grants every Unix socket
// path and must NOT emit redundant /tmp/fence subpath rules.
func TestWrapCommandMacOS_AllowAllUnixSocketsSkipsTMPDIRRules(t *testing.T) {
	cfg := &config.Config{}
	cfg.Network.AllowAllUnixSockets = true
	cmd := wrapCommandMacOSForTest(t, cfg, "true", "", 0, 0, nil, nil)

	for _, rule := range []string{
		`(allow network* (subpath "/tmp/fence"))`,
		`(allow network* (subpath "/private/tmp/fence"))`,
	} {
		if strings.Contains(cmd, rule) {
			t.Errorf("wrapped command should NOT contain %q when allowAllUnixSockets is set (subpath /\" covers everything):\n%s", rule, cmd)
		}
	}
	if !strings.Contains(cmd, `(allow network* (subpath "/"))`) {
		t.Errorf("wrapped command should contain the blanket unix-socket grant:\n%s", cmd)
	}
}

// TestMacOS_DefaultDenyRead verifies that the defaultDenyRead option properly restricts filesystem reads.
func TestMacOS_DefaultDenyRead(t *testing.T) {
	tests := []struct {
		name                      string
		defaultDenyRead           bool
		allowRead                 []string
		wantContainsBlanketAllow  bool
		wantContainsMetadataAllow bool
		wantContainsSystemAllows  bool
		wantContainsUserAllowRead bool
	}{
		{
			name:                      "default mode - blanket allow read",
			defaultDenyRead:           false,
			allowRead:                 nil,
			wantContainsBlanketAllow:  true,
			wantContainsMetadataAllow: false, // No separate metadata allow needed
			wantContainsSystemAllows:  false, // No need for explicit system allows
			wantContainsUserAllowRead: false,
		},
		{
			name:                      "defaultDenyRead enabled - metadata allow, system data allows",
			defaultDenyRead:           true,
			allowRead:                 nil,
			wantContainsBlanketAllow:  false,
			wantContainsMetadataAllow: true, // Should have file-read-metadata for traversal
			wantContainsSystemAllows:  true, // Should have explicit system path allows
			wantContainsUserAllowRead: false,
		},
		{
			name:                      "defaultDenyRead with allowRead paths",
			defaultDenyRead:           true,
			allowRead:                 []string{"/home/user/project"},
			wantContainsBlanketAllow:  false,
			wantContainsMetadataAllow: true,
			wantContainsSystemAllows:  true,
			wantContainsUserAllowRead: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := MacOSSandboxParams{
				Command:         "echo test",
				HTTPProxyPort:   8080,
				SOCKSProxyPort:  1080,
				DefaultDenyRead: tt.defaultDenyRead,
				ReadAllowPaths:  tt.allowRead,
			}

			profile := GenerateSandboxProfile(params)

			// Check for blanket "(allow file-read*)" without path restrictions
			// This appears at the start of read rules section in default mode
			hasBlanketAllow := strings.Contains(profile, "(allow file-read*)\n")
			if hasBlanketAllow != tt.wantContainsBlanketAllow {
				t.Errorf("blanket file-read allow = %v, want %v", hasBlanketAllow, tt.wantContainsBlanketAllow)
			}

			// Check for file-read-metadata allow (for directory traversal in defaultDenyRead mode)
			hasMetadataAllow := strings.Contains(profile, "(allow file-read-metadata)")
			if hasMetadataAllow != tt.wantContainsMetadataAllow {
				t.Errorf("file-read-metadata allow = %v, want %v", hasMetadataAllow, tt.wantContainsMetadataAllow)
			}

			// Check for system path allows (e.g., /usr, /bin) - should use file-read-data in strict mode
			hasSystemAllows := strings.Contains(profile, `(subpath "/usr")`) ||
				strings.Contains(profile, `(subpath "/bin")`)
			if hasSystemAllows != tt.wantContainsSystemAllows {
				t.Errorf("system path allows = %v, want %v\nProfile:\n%s", hasSystemAllows, tt.wantContainsSystemAllows, profile)
			}

			// Check for user-specified allowRead paths
			if tt.wantContainsUserAllowRead && len(tt.allowRead) > 0 {
				hasUserAllow := strings.Contains(profile, tt.allowRead[0])
				if !hasUserAllow {
					t.Errorf("user allowRead path %q not found in profile", tt.allowRead[0])
				}
			}
		})
	}
}

func TestGlobToRegex_DoubleStarMatchesCurrentDirectory(t *testing.T) {
	tests := []struct {
		pattern string
		matches []string
		rejects []string
	}{
		{
			pattern: "**/*.key",
			matches: []string{"secret.key", "nested/secret.key", "nested/deeper/secret.key"},
			rejects: []string{"secret.pem"},
		},
		{
			pattern: "**/.env",
			matches: []string{".env", "nested/.env", "nested/deeper/.env"},
			rejects: []string{".env.local"},
		},
		{
			pattern: "**/.env.*",
			matches: []string{".env.local", "nested/.env.production", "nested/deeper/.env.test"},
			rejects: []string{".env"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			regex := regexp.MustCompile(GlobToRegex(tt.pattern))
			for _, path := range tt.matches {
				if !regex.MatchString(path) {
					t.Fatalf("GlobToRegex(%s) should match %q", tt.pattern, path)
				}
			}
			for _, path := range tt.rejects {
				if regex.MatchString(path) {
					t.Fatalf("GlobToRegex(%s) should not match %q", tt.pattern, path)
				}
			}
		})
	}
}

// TestExpandMacOSTmpPaths verifies that /tmp and /private/tmp paths are properly mirrored.
func TestExpandMacOSPathAliases(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  []string
	}{
		{
			name:  "mirrors /tmp to /private/tmp",
			input: []string{".", "/tmp"},
			want:  []string{".", "/tmp", "/private/tmp"},
		},
		{
			name:  "mirrors /private/tmp to /tmp",
			input: []string{".", "/private/tmp"},
			want:  []string{".", "/private/tmp", "/tmp"},
		},
		{
			name:  "no change when both present",
			input: []string{".", "/tmp", "/private/tmp"},
			want:  []string{".", "/tmp", "/private/tmp"},
		},
		{
			name:  "no change when neither present",
			input: []string{".", "~/.cache"},
			want:  []string{".", "~/.cache"},
		},
		{
			name:  "mirrors /tmp/fence to /private/tmp/fence",
			input: []string{".", "/tmp/fence"},
			want:  []string{".", "/tmp/fence", "/private/tmp/fence"},
		},
		{
			name:  "mirrors /private/tmp/fence to /tmp/fence",
			input: []string{".", "/private/tmp/fence"},
			want:  []string{".", "/private/tmp/fence", "/tmp/fence"},
		},
		{
			name:  "mirrors nested subdirectory",
			input: []string{".", "/tmp/foo/bar"},
			want:  []string{".", "/tmp/foo/bar", "/private/tmp/foo/bar"},
		},
		{
			name:  "no duplicate when mirror already present",
			input: []string{".", "/tmp/fence", "/private/tmp/fence"},
			want:  []string{".", "/tmp/fence", "/private/tmp/fence"},
		},
		{
			name:  "mirrors /var/folders to /private/var/folders",
			input: []string{".", "/var/folders"},
			want:  []string{".", "/var/folders", "/private/var/folders"},
		},
		{
			name:  "mirrors /private/var to /var",
			input: []string{".", "/private/var"},
			want:  []string{".", "/private/var", "/var"},
		},
		{
			name:  "mirrors /var/tmp/foo to /private/var/tmp/foo",
			input: []string{".", "/var/tmp/foo"},
			want:  []string{".", "/var/tmp/foo", "/private/var/tmp/foo"},
		},
		{
			name:  "mirrors /etc/hosts to /private/etc/hosts",
			input: []string{".", "/etc/hosts"},
			want:  []string{".", "/etc/hosts", "/private/etc/hosts"},
		},
		{
			name:  "no cross-alias confusion between /tmp and /var",
			input: []string{".", "/tmp/var"},
			want:  []string{".", "/tmp/var", "/private/tmp/var"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := expandMacOSPathAliases(tt.input)

			if len(got) != len(tt.want) {
				t.Errorf("expandMacOSPathAliases() = %v, want %v", got, tt.want)
				return
			}

			for i, v := range got {
				if v != tt.want[i] {
					t.Errorf("expandMacOSPathAliases()[%d] = %v, want %v", i, v, tt.want[i])
				}
			}
		})
	}
}

func countRuleBlockOccurrences(rules []string, want ...string) int {
	if len(want) == 0 || len(rules) < len(want) {
		return 0
	}

	count := 0
	for i := 0; i <= len(rules)-len(want); i++ {
		matched := true
		for j, line := range want {
			if rules[i+j] != line {
				matched = false
				break
			}
		}
		if matched {
			count++
		}
	}

	return count
}

func TestGenerateWriteRules_DeduplicatesSharedAncestorMoveRules(t *testing.T) {
	logTag := "test-log"
	rules := generateWriteRules(nil, nil, []string{
		"/fence-issue-74-home/.pypirc",
		"/fence-issue-74-home/.netrc",
	}, false, "", logTag)

	tests := []struct {
		name  string
		lines []string
	}{
		{
			name: "shared ancestor literal",
			lines: []string{
				"(deny file-write-unlink",
				`  (literal "/fence-issue-74-home")`,
				`  (with message "test-log"))`,
			},
		},
		{
			name: "first denied file",
			lines: []string{
				"(deny file-write-unlink",
				`  (subpath "/fence-issue-74-home/.pypirc")`,
				`  (with message "test-log"))`,
			},
		},
		{
			name: "second denied file",
			lines: []string{
				"(deny file-write-unlink",
				`  (subpath "/fence-issue-74-home/.netrc")`,
				`  (with message "test-log"))`,
			},
		},
	}

	for _, tt := range tests {
		if got := countRuleBlockOccurrences(rules, tt.lines...); got != 1 {
			t.Fatalf("%s count = %d, want 1\nRules:\n%s", tt.name, got, strings.Join(rules, "\n"))
		}
	}
}

func TestGenerateWriteRules_DeduplicatesExactDuplicateRules(t *testing.T) {
	logTag := "test-log"
	rules := generateWriteRules(nil, nil, []string{
		"/fence-issue-74-dup/.pypirc",
		"/fence-issue-74-dup/.pypirc",
	}, false, "", logTag)

	tests := []struct {
		name  string
		lines []string
	}{
		{
			name: "direct deny",
			lines: []string{
				"(deny file-write*",
				`  (subpath "/fence-issue-74-dup/.pypirc")`,
				`  (with message "test-log"))`,
			},
		},
		{
			name: "move deny",
			lines: []string{
				"(deny file-write-unlink",
				`  (subpath "/fence-issue-74-dup/.pypirc")`,
				`  (with message "test-log"))`,
			},
		},
		{
			name: "ancestor literal",
			lines: []string{
				"(deny file-write-unlink",
				`  (literal "/fence-issue-74-dup")`,
				`  (with message "test-log"))`,
			},
		},
	}

	for _, tt := range tests {
		if got := countRuleBlockOccurrences(rules, tt.lines...); got != 1 {
			t.Fatalf("%s count = %d, want 1\nRules:\n%s", tt.name, got, strings.Join(rules, "\n"))
		}
	}
}

func TestGenerateWriteRules_UsesWorkspaceScopedMandatoryDenyPatterns(t *testing.T) {
	originalWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}

	workspace := t.TempDir()
	if err := os.Chdir(workspace); err != nil {
		t.Fatalf("failed to chdir to workspace: %v", err)
	}
	defer func() {
		_ = os.Chdir(originalWD)
	}()

	rules := generateWriteRules([]string{workspace}, nil, nil, false, workspace, "test-log")
	joinedRules := strings.Join(rules, "\n")

	scopedRegex := GlobToRegex(filepath.Join(ResolveSandboxWorkingDir(workspace), "**", ".idea", "**"))
	expectedRule := `(regex #"` + strings.ReplaceAll(scopedRegex, `"`, `\"`) + `")`
	if !strings.Contains(joinedRules, expectedRule) {
		t.Fatalf("expected scoped .idea deny regex in rules, got:\n%s", joinedRules)
	}

	unscopedRegex := GlobToRegex("**/.idea/**")
	unexpectedRule := `(regex #"` + strings.ReplaceAll(unscopedRegex, `"`, `\"`) + `")`
	if strings.Contains(joinedRules, unexpectedRule) {
		t.Fatalf("unexpected unscoped .idea deny regex in rules:\n%s", joinedRules)
	}
}

// TestWrapCommandMacOS_ExposedHostPathsGrantReadAndWrite verifies that paths
// registered via Manager.ExposeHostPath appear in BOTH the read and write
// allowlists when writable=true, and read-only when writable=false. Without
// the read-side entry, a writable exposure would be open(O_RDWR)-but-
// unreadable under defaultDenyRead (the file-read-data and file-write*
// operation classes are disjoint in seatbelt).
func TestWrapCommandMacOS_ExposedHostPathsGrantReadAndWrite(t *testing.T) {
	cfg := &config.Config{
		Filesystem: config.FilesystemConfig{
			DefaultDenyRead: true,
		},
	}

	tmpDir := t.TempDir()
	roPath := filepath.Join(tmpDir, "ro.yml")
	rwPath := filepath.Join(tmpDir, "rw")
	if err := os.WriteFile(roPath, []byte("x: 1\n"), 0o600); err != nil {
		t.Fatalf("write ro: %v", err)
	}
	if err := os.Mkdir(rwPath, 0o700); err != nil {
		t.Fatalf("mkdir rw: %v", err)
	}

	cmd := wrapCommandMacOSForTest(t, cfg, "true", "", 8080, 1080, nil, []exposedHostPath{
		{path: roPath, writable: false},
		{path: rwPath, writable: true},
	})

	// The rule generator passes paths through NormalizePath, which resolves
	// symlinks (/var → /private/var on macOS). Match the resolved form.
	roResolved := NormalizePath(roPath)
	rwResolved := NormalizePath(rwPath)

	readRO := "(allow file-read-data\n  (subpath " + escapePath(roResolved) + "))"
	readRW := "(allow file-read-data\n  (subpath " + escapePath(rwResolved) + "))"
	writeRW := "(allow file-write*\n  (subpath " + escapePath(rwResolved) + ")"
	writeRO := "(allow file-write*\n  (subpath " + escapePath(roResolved) + ")"

	if !strings.Contains(cmd, readRO) {
		t.Errorf("expected read-only exposure to produce file-read-data rule for %s in profile:\n%s", roResolved, cmd)
	}
	if !strings.Contains(cmd, readRW) {
		t.Errorf("expected writable exposure to ALSO produce file-read-data rule for %s (defaultDenyRead bug fix) in profile:\n%s", rwResolved, cmd)
	}
	if !strings.Contains(cmd, writeRW) {
		t.Errorf("expected writable exposure to produce file-write* rule for %s in profile:\n%s", rwResolved, cmd)
	}
	if strings.Contains(cmd, writeRO) {
		t.Errorf("read-only exposure must NOT produce a file-write* rule for %s, profile:\n%s", roResolved, cmd)
	}
}

// TestMacOS_DenyReadRegexFormat verifies that filesystem regex rules use the
// raw regex literal format (#"...") required for robust precedence and
// backslash handling in macOS Seatbelt.
func TestMacOS_DenyReadRegexFormat(t *testing.T) {
	cfg := &config.Config{
		Filesystem: config.FilesystemConfig{
			DefaultDenyRead: true,
			AllowRead:       []string{"**/.env"},
			DenyRead:        []string{"**/.env.local"},
		},
	}

	params := buildMacOSParamsForTest(cfg)
	profile := GenerateSandboxProfile(params)

	// We expect the RAW regex literal format #"..."
	expectedAllowRule := `(allow file-read-data
  (regex #"^(.*/)?\.env$")`

	expectedDenyRule := `(deny file-read*
  (regex #"^(.*/)?\.env\.local$")`

	if !strings.Contains(profile, expectedAllowRule) {
		t.Errorf("Profile does not use the required raw regex literal format (#\"...\") for allow rules.\nGot:\n%s", profile)
	}

	if !strings.Contains(profile, expectedDenyRule) {
		t.Errorf("Profile does not use the required raw regex literal format (#\"...\") for deny rules.\nGot:\n%s", profile)
	}
}

// TestMacOS_DefaultDenyReadPrecedenceRegression verifies that in defaultDenyRead mode,
// denied paths also produce explicit, specific deny rules for both file-read-data
// and file-read-metadata. In macOS Seatbelt, a specific allow rule (such as file-read-data)
// is not overridden by a general wildcard deny rule (such as file-read*). Thus, specific
// deny rules are necessary to prevent precedence-based bypasses.
func TestMacOS_DefaultDenyReadPrecedenceRegression(t *testing.T) {
	cfg := &config.Config{
		Filesystem: config.FilesystemConfig{
			DefaultDenyRead: true,
			AllowRead:       []string{"."},
			DenyRead:        []string{"**/.env"},
		},
	}

	params := buildMacOSParamsForTest(cfg)
	profile := GenerateSandboxProfile(params)

	expectedRules := []string{
		`(deny file-read*
  (regex #"^(.*/)?\.env$")`,
		`(deny file-read-data
  (regex #"^(.*/)?\.env$")`,
		`(deny file-read-metadata
  (regex #"^(.*/)?\.env$")`,
	}

	for _, expectedRule := range expectedRules {
		if !strings.Contains(profile, expectedRule) {
			t.Errorf("Expected profile to contain specific deny rule:\n%s\n\nGot profile:\n%s", expectedRule, profile)
		}
	}
}

// TestWrapCommandMacOS_ExposedHostPathsSkipsMissing verifies that a registered
// path which no longer exists at wrap time is silently dropped (with a warning
// log) rather than producing a rule for a nonexistent subpath. This protects
// against TOCTOU confusion where a path exists at ExposeHostPath registration
// but is deleted before the sandbox launches.
//
// Runs in defaultDenyRead mode because that's where exposed paths appear as
// individual subpath rules (in permissive mode reads are globally allowed and
// paths aren't enumerated).
func TestWrapCommandMacOS_ExposedHostPathsSkipsMissing(t *testing.T) {
	cfg := &config.Config{
		Filesystem: config.FilesystemConfig{
			DefaultDenyRead: true,
		},
	}

	tmpDir := t.TempDir()
	good := filepath.Join(tmpDir, "ok.yml")
	if err := os.WriteFile(good, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write good: %v", err)
	}
	missing := filepath.Join(tmpDir, "does-not-exist.yml")

	cmd := wrapCommandMacOSForTest(t, cfg, "true", "", 8080, 1080, nil, []exposedHostPath{
		{path: good, writable: false},
		{path: missing, writable: false},
	})

	// Rule generator resolves symlinks (/var → /private/var on macOS).
	goodResolved := NormalizePath(good)
	missingResolved := NormalizePath(missing)

	if strings.Contains(cmd, escapePath(missingResolved)) {
		t.Errorf("missing exposed host path %q should not appear in seatbelt profile, got:\n%s", missingResolved, cmd)
	}
	if !strings.Contains(cmd, escapePath(goodResolved)) {
		t.Errorf("existing exposed host path %q should appear in seatbelt profile, got:\n%s", goodResolved, cmd)
	}
}

// seatbeltReadVerdict evaluates generated read rules for a read operation.
func seatbeltReadVerdict(t *testing.T, rules []string, op, path string) bool {
	t.Helper()
	return seatbeltVerdict(t, rules, op, "file-read*", path)
}

// seatbeltVerdict evaluates generated rules the way Seatbelt does: the last
// rule matching the operation (by name or through wildcard) and the path
// decides. It understands the filters the rule generators emit.
func seatbeltVerdict(t *testing.T, rules []string, op, wildcard, path string) bool {
	t.Helper()
	filterRe := regexp.MustCompile(`\((subpath|literal) ("(?:[^"\\]|\\.)*")\)|\(regex #"((?:[^"\\]|\\.)*)"\)`)
	headRe := regexp.MustCompile(`^\((allow|deny) ([a-z*-]+)`)

	var grouped []string
	for _, line := range rules {
		if strings.HasPrefix(line, "(") {
			grouped = append(grouped, line)
		} else {
			grouped[len(grouped)-1] += "\n" + line
		}
	}

	allowed := false
	for _, rule := range grouped {
		head := headRe.FindStringSubmatch(rule)
		if head == nil {
			t.Fatalf("unparsed rule: %s", rule)
		}
		if head[2] != op && head[2] != wildcard {
			continue
		}
		matches := true
		for _, filter := range filterRe.FindAllStringSubmatch(rule, -1) {
			switch filter[1] {
			case "subpath":
				matches = matches && pathContains(mustUnquote(t, filter[2]), path)
			case "literal":
				matches = matches && mustUnquote(t, filter[2]) == path
			default:
				matches = matches && regexp.MustCompile(strings.ReplaceAll(filter[3], `\"`, `"`)).MatchString(path)
			}
		}
		if matches {
			allowed = head[1] == "allow"
		}
	}
	return allowed
}

func mustUnquote(t *testing.T, quoted string) string {
	t.Helper()
	unquoted, err := strconv.Unquote(quoted)
	if err != nil {
		t.Fatalf("failed to unquote %s: %v", quoted, err)
	}
	return unquoted
}

func TestGenerateReadRules_CarveOuts(t *testing.T) {
	root := newCarveOutTree(t)

	for _, tc := range carveOutCases {
		for _, defaultDenyRead := range []bool{false, true} {
			name := tc.name + "/read-mostly"
			if defaultDenyRead {
				name = tc.name + "/defaultDenyRead"
			}
			t.Run(name, func(t *testing.T) {
				fs := tc.filesystemConfig(root, defaultDenyRead)
				rules := generateReadRules(defaultDenyRead, false, fs.AllowRead, fs.DenyRead, "tag")
				for _, path := range joinAll(root, tc.open) {
					if !seatbeltReadVerdict(t, rules, "file-read-data", path) {
						t.Errorf("expected profile to allow reading %s\n%s", path, strings.Join(rules, "\n"))
					}
				}
				for _, path := range joinAll(root, tc.blocked) {
					if seatbeltReadVerdict(t, rules, "file-read-data", path) {
						t.Errorf("expected profile to deny reading %s\n%s", path, strings.Join(rules, "\n"))
					}
				}
			})
		}
	}
}

func TestGenerateReadRules_CarveOutRuleOrder(t *testing.T) {
	root := newCarveOutTree(t)
	in := func(name string) string { return filepath.Join(root, name) }

	rules := generateReadRules(false, false,
		[]string{in("d/sub")},
		[]string{in("d/sub/deep"), in("d")},
		"tag",
	)
	profile := strings.Join(rules, "\n")

	denyOuter := fmt.Sprintf("(deny file-read*\n  (subpath %s)", escapePath(in("d")))
	allowCarve := fmt.Sprintf("(allow file-read*\n  (subpath %s))", escapePath(in("d/sub")))
	denyInner := fmt.Sprintf("(deny file-read*\n  (subpath %s)", escapePath(in("d/sub/deep")))
	statParent := fmt.Sprintf("(allow file-read-metadata\n  (literal %s))", escapePath(in("d")))

	outerIdx := strings.Index(profile, denyOuter)
	carveIdx := strings.Index(profile, allowCarve)
	innerIdx := strings.LastIndex(profile, denyInner)
	if outerIdx < 0 || carveIdx < 0 || innerIdx < 0 {
		t.Fatalf("expected deny, carve-out and nested deny rules, got:\n%s", profile)
	}
	if outerIdx >= carveIdx || carveIdx >= innerIdx {
		t.Errorf("expected order deny d < allow d/sub < deny d/sub/deep, got %d, %d, %d:\n%s", outerIdx, carveIdx, innerIdx, profile)
	}
	if !strings.Contains(profile, statParent) {
		t.Errorf("expected the closed parent to stay stat-able, got:\n%s", profile)
	}

	// The closed parent must not become listable.
	if seatbeltReadVerdict(t, rules, "file-read-data", in("d")) {
		t.Errorf("closed parent must stay unreadable:\n%s", profile)
	}
	if !seatbeltReadVerdict(t, rules, "file-read-metadata", in("d")) {
		t.Errorf("closed parent must be stat-able:\n%s", profile)
	}

	// Renaming the denied folder away must stay blocked.
	if !strings.Contains(profile, fmt.Sprintf("(deny file-write-unlink\n  (subpath %s)", escapePath(in("d")))) {
		t.Errorf("expected move-blocking rule for the denied folder, got:\n%s", profile)
	}
}

func TestGenerateReadCarveOutRules_NoneWithoutCarveOut(t *testing.T) {
	policy := newPathPolicy([]string{"/opt/tools", "/home/user/.ssh/*"}, []string{"/home/user/.ssh", "**/.env"})
	if rules := generateReadCarveOutRules(policy, []string{"file-read*"}, "tag"); rules != nil {
		t.Fatalf("expected no carve-out rules, got:\n%s", strings.Join(rules, "\n"))
	}
}

// An exposed host path follows the allowRead rules on macOS: it reopens a
// denied parent, and loses to a deny on the same path.
func TestWrapCommandMacOS_ExposedHostPathIsACarveOut(t *testing.T) {
	root := newCarveOutTree(t)
	exposed := filepath.Join(root, "d", "f")
	cfg := &config.Config{Filesystem: config.FilesystemConfig{DenyRead: []string{filepath.Join(root, "d")}}}

	cmd := wrapCommandMacOSForTest(t, cfg, "true", "", 8080, 1080, nil, []exposedHostPath{{path: exposed}})
	if !strings.Contains(cmd, fmt.Sprintf("(allow file-read*\n  (subpath %s))", escapePath(exposed))) {
		t.Errorf("expected exposed path to be reopened inside the denied folder, got:\n%s", cmd)
	}
}

func TestGenerateWriteRules_CarveOuts(t *testing.T) {
	root := newCarveOutTree(t)

	for _, tc := range carveOutCases {
		t.Run(tc.name, func(t *testing.T) {
			fs := tc.writeConfig(root)
			rules := generateWriteRules(fs.AllowWrite, fs.AllowWrite, fs.DenyWrite, false, root, "tag")
			for _, path := range joinAll(root, tc.open) {
				for _, op := range []string{"file-write-data", "file-write-unlink"} {
					if !seatbeltVerdict(t, rules, op, "file-write*", path) {
						t.Errorf("expected profile to allow %s on %s\n%s", op, path, strings.Join(rules, "\n"))
					}
				}
			}
			for _, path := range joinAll(root, tc.blocked) {
				for _, op := range []string{"file-write-data", "file-write-unlink"} {
					if seatbeltVerdict(t, rules, op, "file-write*", path) {
						t.Errorf("expected profile to deny %s on %s\n%s", op, path, strings.Join(rules, "\n"))
					}
				}
			}
		})
	}
}

func TestGenerateWriteRules_CarveOutKeepsMandatoryProtection(t *testing.T) {
	root := newCarveOutTree(t)
	in := func(name string) string { return filepath.Join(root, name) }

	rules := generateWriteRules([]string{root, in("d/sub")}, []string{root, in("d/sub")}, []string{in("d")}, false, root, "tag")

	if !seatbeltVerdict(t, rules, "file-write-data", "file-write*", in("d/sub/x")) {
		t.Fatalf("expected the carve-out to be writable:\n%s", strings.Join(rules, "\n"))
	}
	for _, path := range []string{in("d/sub/.bashrc"), in("d/sub/.git/hooks/pre-commit")} {
		if seatbeltVerdict(t, rules, "file-write-data", "file-write*", path) {
			t.Errorf("expected dangerous path %s to stay blocked:\n%s", path, strings.Join(rules, "\n"))
		}
	}
	// The denied folder itself must not be renamed away.
	if seatbeltVerdict(t, rules, "file-write-unlink", "file-write*", in("d")) {
		t.Errorf("expected the denied folder to stay unmovable:\n%s", strings.Join(rules, "\n"))
	}
}

func TestGenerateWriteRules_DefaultWritePathIsNotACarveOut(t *testing.T) {
	rules := generateWriteRules([]string{"/opt/state/cache"}, nil, []string{"/opt/state"}, false, "/workspace", "tag")
	if seatbeltVerdict(t, rules, "file-write-data", "file-write*", "/opt/state/cache/x") {
		t.Fatalf("an allow path outside the carve-out list must not reopen a deny:\n%s", strings.Join(rules, "\n"))
	}
}

// A denyRead entry given by a symlink also closes the link itself, so
// readlink does not show where the denied folder really is. A carve-out below
// it must be reachable through the link, which needs the link stat-able. On
// macOS that is the permission readlink uses, so the target shows again.
func TestGenerateReadRules_DenyGivenByLinkClosesTheLink(t *testing.T) {
	root := newCarveOutTree(t)
	target := filepath.Join(root, "d")
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	rules := generateReadRules(false, false, nil, []string{link}, "tag")
	for _, op := range []string{"file-read-data", "file-read-metadata"} {
		if seatbeltReadVerdict(t, rules, op, link) {
			t.Errorf("expected %s on the link to be denied:\n%s", op, strings.Join(rules, "\n"))
		}
	}
	if seatbeltReadVerdict(t, rules, "file-read-data", filepath.Join(target, "f")) {
		t.Errorf("expected the target to be denied:\n%s", strings.Join(rules, "\n"))
	}

	rules = generateReadRules(false, false, []string{filepath.Join(link, "f")}, []string{link}, "tag")
	if seatbeltReadVerdict(t, rules, "file-read-data", link) {
		t.Errorf("expected the link to stay unreadable with a carve-out:\n%s", strings.Join(rules, "\n"))
	}
	if !seatbeltReadVerdict(t, rules, "file-read-metadata", link) {
		t.Errorf("expected the link to be stat-able with a carve-out:\n%s", strings.Join(rules, "\n"))
	}
	if !seatbeltReadVerdict(t, rules, "file-read-data", filepath.Join(target, "f")) {
		t.Errorf("expected the carve-out to be readable:\n%s", strings.Join(rules, "\n"))
	}
}

// The localhost outbound rule must filter on the destination. A "local ip"
// filter names the socket's own end and lets a process connect anywhere.
func TestMacOS_LocalOutboundRuleFiltersOnRemoteAddress(t *testing.T) {
	cfg := &config.Config{
		Network: config.NetworkConfig{
			AllowedDomains:    []string{"example.com"},
			AllowLocalBinding: true,
		},
	}

	profile := GenerateSandboxProfile(buildMacOSParamsForTest(cfg))

	if !strings.Contains(profile, `(allow network-outbound (remote ip "localhost:*"))`) {
		t.Errorf("expected localhost outbound rule on the remote address, got:\n%s", profile)
	}
	if strings.Contains(profile, "(allow network-outbound (local ip") {
		t.Errorf("outbound rule must not filter on the local address, got:\n%s", profile)
	}
}

func TestGetMacOSUserFolders(t *testing.T) {
	tests := []struct {
		name    string
		confstr string
		tmpdir  string
		want    []string
	}{
		{"confstr only, TMPDIR elsewhere", "/var/folders/ab/xyz123/T/", "/tmp/fence", []string{"/var/folders/ab/xyz123", "/private/var/folders/ab/xyz123"}},
		{"TMPDIR only", "", "/private/var/folders/ab/xyz123/T", []string{"/private/var/folders/ab/xyz123", "/var/folders/ab/xyz123"}},
		{"both agree", "/var/folders/ab/xyz123/T/", "/var/folders/ab/xyz123/T/", []string{"/var/folders/ab/xyz123", "/private/var/folders/ab/xyz123"}},
		{"cache folder", "/var/folders/ab/xyz123/C/", "", []string{"/var/folders/ab/xyz123", "/private/var/folders/ab/xyz123"}},
		{"neither matches", "/tmp", "/tmp/fence", nil},
		{"deeper folder is not the per-user one", "/var/folders/ab/xyz123/T/sub", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubDarwinUserTempDir(t, tt.confstr)
			t.Setenv("TMPDIR", tt.tmpdir)
			if got := getMacOSUserFolders(); !slices.Equal(got, tt.want) {
				t.Errorf("getMacOSUserFolders() = %v, want %v", got, tt.want)
			}
		})
	}
}

// The per-user folder is writable and readable in every profile, in both
// spellings, wherever TMPDIR points; under strictDenyRead it is writable only,
// like the other default paths.
func TestMacOS_UserFolderReadableAndWritable(t *testing.T) {
	stubDarwinUserTempDir(t, "/var/folders/ab/xyz123/T/")
	t.Setenv("TMPDIR", "/tmp/fence")
	spellings := []string{"/var/folders/ab/xyz123", "/private/var/folders/ab/xyz123"}

	for _, spelling := range spellings {
		if !slices.Contains(GetDefaultWritePaths(), spelling) {
			t.Errorf("GetDefaultWritePaths() should contain %q", spelling)
		}
		if !slices.Contains(GetDefaultReadablePaths(), spelling) {
			t.Errorf("GetDefaultReadablePaths() should contain %q", spelling)
		}
	}

	tests := []struct {
		name            string
		defaultDenyRead bool
		strictDenyRead  bool
		wantReadRule    bool
	}{
		{"reads allowed by default", false, false, false},
		{"defaultDenyRead", true, false, true},
		{"strictDenyRead", true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{Filesystem: config.FilesystemConfig{DefaultDenyRead: tt.defaultDenyRead, StrictDenyRead: tt.strictDenyRead}}
			profile := GenerateSandboxProfile(buildMacOSParamsForTest(cfg))
			for _, spelling := range spellings {
				if write := "(allow file-write*\n  (subpath " + escapePath(spelling) + ")"; !strings.Contains(profile, write) {
					t.Errorf("profile should let %s be written:\n%s", spelling, profile)
				}
				read := "(allow file-read-data\n  (subpath " + escapePath(spelling) + "))"
				if got := strings.Contains(profile, read); got != tt.wantReadRule {
					t.Errorf("file-read-data rule for %s: got %v, want %v:\n%s", spelling, got, tt.wantReadRule, profile)
				}
			}
			if !tt.defaultDenyRead && !strings.Contains(profile, "(allow file-read*)") {
				t.Errorf("without defaultDenyRead every path is readable:\n%s", profile)
			}
		})
	}
}

// A user's denyRead or denyWrite inside the per-user folder wins over the
// default that opens it.
func TestMacOS_UserFolderDenyWins(t *testing.T) {
	stubDarwinUserTempDir(t, "/var/folders/ab/xyz123/T/")
	closed := "/var/folders/ab/xyz123/C/closed"
	for _, spelling := range []string{closed, "/private" + closed} {
		readRules := generateReadRules(true, false, nil, []string{closed}, "tag")
		if seatbeltReadVerdict(t, readRules, "file-read-data", spelling+"/x") {
			t.Errorf("denyRead should close %s:\n%s", spelling, strings.Join(readRules, "\n"))
		}
		if !seatbeltReadVerdict(t, readRules, "file-read-data", "/var/folders/ab/xyz123/T/x") {
			t.Errorf("the rest of the per-user folder should stay readable:\n%s", strings.Join(readRules, "\n"))
		}

		writeRules := generateWriteRules(expandMacOSPathAliases(GetDefaultWritePaths()), nil, []string{closed}, false, "/workspace", "tag")
		if seatbeltVerdict(t, writeRules, "file-write-data", "file-write*", spelling+"/x") {
			t.Errorf("denyWrite should close %s:\n%s", spelling, strings.Join(writeRules, "\n"))
		}
		if !seatbeltVerdict(t, writeRules, "file-write-data", "file-write*", "/private/var/folders/ab/xyz123/T/x") {
			t.Errorf("the rest of the per-user folder should stay writable:\n%s", strings.Join(writeRules, "\n"))
		}
	}
}

// The profile is passed to sandbox-exec as a file: as an argument it counts
// against kern.argmax.
func TestWrapCommandMacOS_PassesProfileAsFile(t *testing.T) {
	base := t.TempDir()
	stubDarwinUserTempDir(t, base)
	profileDir := filepath.Join(base, macOSProfileDirName)

	cfg := &config.Config{}
	for i := range 2000 {
		cfg.Filesystem.AllowWrite = append(cfg.Filesystem.AllowWrite, fmt.Sprintf("/opt/many/path-%04d", i))
	}
	wrapped, profileFile, err := WrapCommandMacOS(cfg, "echo hello", "", 8080, 1080, nil, nil, false, ShellModeDefault, false, false)
	if err != nil {
		t.Fatalf("WrapCommandMacOS: %v", err)
	}

	if filepath.Dir(profileFile) != profileDir {
		t.Errorf("profile file %s should be in %s", profileFile, profileDir)
	}
	if !strings.Contains(wrapped, " sandbox-exec -f "+profileFile+" ") {
		t.Errorf("wrapped command should name the profile file with -f:\n%s", wrapped)
	}
	if strings.Contains(wrapped, " -p ") || strings.Contains(wrapped, "(version 1)") || strings.Contains(wrapped, "/opt/many/path-0000") {
		t.Errorf("wrapped command should not carry the profile:\n%s", wrapped)
	}
	if len(wrapped) > 4096 {
		t.Errorf("wrapped command is %d bytes: it should not grow with the profile", len(wrapped))
	}

	data, err := os.ReadFile(profileFile) //nolint:gosec // path returned by WrapCommandMacOS
	if err != nil {
		t.Fatalf("read profile file: %v", err)
	}
	profile := string(data)
	if !strings.HasPrefix(profile, "(version 1)") || !strings.Contains(profile, `(subpath "/opt/many/path-1999")`) {
		t.Errorf("profile file should hold the whole profile, got %d bytes", len(profile))
	}
	for _, spelling := range expandMacOSPathAliases([]string{NormalizePath(profileDir)}) {
		if deny := "(deny file-write*\n  (subpath " + escapePath(spelling) + ")"; !strings.Contains(profile, deny) {
			t.Errorf("profile should deny writing to the profile folder %s", spelling)
		}
	}

	if info, err := os.Stat(profileFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("profile file should have mode 0600, got %v (err %v)", info.Mode(), err)
	}
	if info, err := os.Stat(profileDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("profile folder should have mode 0700, got %v (err %v)", info.Mode(), err)
	}

	_, second, err := WrapCommandMacOS(cfg, "echo hello", "", 8080, 1080, nil, nil, false, ShellModeDefault, false, false)
	if err != nil {
		t.Fatalf("WrapCommandMacOS: %v", err)
	}
	if second == profileFile {
		t.Errorf("each wrapped command should get its own profile file, got %s twice", second)
	}
}

func TestWriteMacOSProfile_RefusesAFolderOpenToOthers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), macOSProfileDirName)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the unsafe mode under test
		t.Fatal(err)
	}
	if _, err := writeMacOSProfile(dir, "(version 1)"); err == nil {
		t.Error("expected a folder writable by others to be refused")
	}

	link := filepath.Join(t.TempDir(), macOSProfileDirName)
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := writeMacOSProfile(link, "(version 1)"); err == nil {
		t.Error("expected a symlink to be refused")
	}
}

// Single ports of localhost: the ones listed and no other, whether or not
// the command may listen; a port it serves is opened both ways.
func TestMacOS_LocalhostSinglePorts(t *testing.T) {
	yes := true
	outbound := func(port string) string { return `(allow network-outbound (remote ip "localhost:` + port + `"))` }
	profile := GenerateSandboxProfile(buildMacOSParamsForTest(&config.Config{Network: config.NetworkConfig{
		AllowLocalOutbound: &yes, AllowLocalOutboundPorts: []int{5432, 6379}, AllowLocalBindingPorts: []int{3000},
	}}))
	for _, want := range []string{outbound("5432"), outbound("6379"), outbound("3000"),
		`(allow network-bind (local ip "localhost:3000"))`, `(allow network-inbound (local ip "localhost:3000"))`} {
		if !strings.Contains(profile, want) {
			t.Errorf("the profile lacks %s", want)
		}
	}
	if strings.Contains(profile, `localhost:*`) {
		t.Error("the profile opens every port of localhost")
	}

	// Listed ports narrow the outbound side of a command that listens anywhere.
	profile = GenerateSandboxProfile(buildMacOSParamsForTest(&config.Config{Network: config.NetworkConfig{
		AllowLocalBinding: true, AllowLocalOutboundPorts: []int{5432},
	}}))
	if strings.Contains(profile, outbound("*")) || !strings.Contains(profile, outbound("5432")) || !strings.Contains(profile, `(allow network-bind (local ip "localhost:*"))`) {
		t.Errorf("binding open, outbound to one port:\n%s", profile)
	}

	// Not allowed at all: the list opens nothing.
	no := false
	profile = GenerateSandboxProfile(buildMacOSParamsForTest(&config.Config{Network: config.NetworkConfig{
		AllowLocalOutbound: &no, AllowLocalOutboundPorts: []int{5432},
	}}))
	if strings.Contains(profile, outbound("5432")) {
		t.Error("a port was opened with allowLocalOutbound false")
	}
}

// With reading closed by default, a readable path gives its extended
// attributes too, and a denied one inside it does not.
func TestMacOS_DefaultDenyRead_ExtendedAttributes(t *testing.T) {
	rules := generateReadRules(true, false, []string{"/Users/u/proj"}, []string{"/Users/u/proj/private"}, "tag")
	for path, want := range map[string]bool{
		"/Users/u/proj/f":         true,
		"/Users/u/proj/private/f": false,
		"/Users/u/other":          false,
	} {
		if got := seatbeltReadVerdict(t, rules, "file-read-xattr", path); got != want {
			t.Errorf("attributes of %s readable = %v, want %v", path, got, want)
		}
	}
}

func TestMacOS_ProfileCarriesTheSessionSuffix(t *testing.T) {
	own := GetSessionSuffix()
	t.Cleanup(func() { sessionSuffix = own })

	if err := SetSessionSuffix("_feedc0de1_SBX"); err != nil {
		t.Fatal(err)
	}
	profile := GenerateSandboxProfile(MacOSSandboxParams{Command: "true", ReadDenyPaths: []string{"/tmp/closed"}})
	tag := "CMD64_" + EncodeSandboxedCommand("true") + "_END_feedc0de1_SBX"
	if !strings.Contains(profile, fmt.Sprintf("(deny default (with message %q))", tag)) {
		t.Errorf("the default deny does not carry the suffix that was set:\n%s", profile[:200])
	}
	if messages, tagged := strings.Count(profile, "(with message "), strings.Count(profile, fmt.Sprintf("(with message %q)", tag)); messages < 2 || messages != tagged {
		t.Errorf("%d of the %d messages of the profile carry the suffix that was set", tagged, messages)
	}
}
