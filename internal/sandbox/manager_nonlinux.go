//go:build !linux

package sandbox

func (m *Manager) initializePlatformNetworking() error {
	return nil
}

// externalProxyPortInSandbox is the port the sandboxed command reaches the
// caller's proxy on: the proxy's own, the command shares this machine's
// loopback.
func (m *Manager) externalProxyPortInSandbox() int { return m.externalProxyPort }
