//go:build !unix && !windows

package installation

func processAlive(_ int) bool {
	return false
}
