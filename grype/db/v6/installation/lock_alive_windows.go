//go:build windows

package installation

// Windows does not expose a portable kill(pid, 0) equivalent through the
// standard library. The owner timestamp fallback in lockIsStale is used.
func processAlive(_ int) bool {
	return false
}
