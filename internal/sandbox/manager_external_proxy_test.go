package sandbox

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/fencesandbox/fence/internal/config"
)

func TestSetExternalProxyRejectsBadPorts(t *testing.T) {
	m := NewManager(&config.Config{}, false, false)
	for _, port := range []int{0, -1, 65536} {
		if err := m.SetExternalProxy(port); err == nil {
			t.Errorf("SetExternalProxy(%d) was taken", port)
		}
	}
	if got := m.ExternalProxyAddr(); got != "" {
		t.Errorf("ExternalProxyAddr() without an external proxy = %q", got)
	}
}

// The caller's proxy decides: a config that still asks fence's own
// proxies to is refused, and nothing is started.
func TestExternalProxyRefusesDomainLists(t *testing.T) {
	for name, cfg := range map[string]*config.Config{
		"allowedDomains": {Network: config.NetworkConfig{AllowedDomains: []string{"example.com"}}},
		"deniedDomains":  {Network: config.NetworkConfig{DeniedDomains: []string{"example.com"}}},
		"upstreamProxy":  {Network: config.NetworkConfig{UpstreamProxy: "http://127.0.0.1:8080"}},
	} {
		m := NewManager(cfg, false, false)
		if err := m.SetExternalProxy(41001); err != nil {
			t.Fatal(err)
		}
		if err := m.startProxies(); err == nil || !strings.Contains(err.Error(), "external proxy") {
			t.Errorf("%s with an external proxy: %v", name, err)
		}
		if m.httpProxy != nil || m.socksProxy != nil {
			t.Errorf("%s: a proxy of fence's own was started", name)
		}
	}
}

// With a proxy of the caller's, fence starts none: both ports are the
// caller's.
func TestExternalProxyStartsNoProxy(t *testing.T) {
	m := NewManager(&config.Config{}, false, false)
	if err := m.SetExternalProxy(41001); err != nil {
		t.Fatal(err)
	}
	if err := m.startProxies(); err != nil {
		t.Fatal(err)
	}
	if m.httpProxy != nil || m.socksProxy != nil || m.HTTPPort() != 41001 || m.SOCKSPort() != 41001 {
		t.Errorf("proxies %v %v, ports %d %d", m.httpProxy, m.socksProxy, m.HTTPPort(), m.SOCKSPort())
	}
	m.stopProxies() // none to stop
}

// On macOS the command connects to the caller's proxy and to nothing else
// of the network, does not bind the proxy's port, and is given no proxy
// variable on its command line.
func TestExternalProxyMacOSProfileAndEnv(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the macOS profile")
	}
	stubDarwinUserTempDir(t, t.TempDir())
	m := NewManager(&config.Config{}, false, false)
	if err := m.SetExternalProxy(41001); err != nil {
		t.Fatal(err)
	}
	if err := m.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	if got := m.ExternalProxyAddr(); got != "127.0.0.1:41001" {
		t.Errorf("ExternalProxyAddr() = %q", got)
	}
	if err := m.SetExternalProxy(41002); err == nil {
		t.Error("SetExternalProxy after Initialize was taken")
	}
	wrapped, err := m.WrapCommand("echo hello")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(wrapped), "_proxy=") || strings.Contains(wrapped, "41001") {
		t.Errorf("the command line names a proxy:\n%s", wrapped)
	}
	if !strings.Contains(wrapped, "FENCE_SANDBOX=1") {
		t.Errorf("the command line lost fence's own variables:\n%s", wrapped)
	}
	m.profileFilesMu.Lock()
	file := m.profileFiles[len(m.profileFiles)-1]
	m.profileFilesMu.Unlock()
	profile, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(profile), `(allow network-outbound (remote ip "localhost:41001"))`); n != 1 {
		t.Errorf("the profile opens the proxy's port %d times", n)
	}
	for _, not := range []string{`(allow network-bind (local ip "localhost:41001"))`, `(allow network-inbound (local ip "localhost:41001"))`} {
		if strings.Contains(string(profile), not) {
			t.Errorf("the profile has %s", not)
		}
	}
}
