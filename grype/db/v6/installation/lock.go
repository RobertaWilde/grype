package installation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/anchore/grype/internal/log"
)

const updateLockDirName = ".update.lock"

type lockOwner struct {
	PID        int    `json:"pid"`
	AcquiredAt string `json:"acquiredAt"`
}

// withUpdateLock serializes all mutations of the DB cache directory across
// goroutines and processes. Directory creation is atomic on the filesystems
// Grype supports, so it is used instead of an advisory OS-specific lock.
func (c curator) withUpdateLock(fn func() error) error {
	if err := os.MkdirAll(c.config.DBRootDir, 0o700); err != nil {
		return fmt.Errorf("unable to create db root dir: %w", err)
	}

	lockDir := filepath.Join(c.config.DBRootDir, updateLockDirName)
	timeout := c.config.LockTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	deadline := time.Now().Add(timeout)

	for {
		err := os.Mkdir(lockDir, 0o700)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			return fmt.Errorf("unable to acquire vulnerability database update lock: %w", err)
		}

		if c.lockIsStale(lockDir) {
			log.WithFields("lock", lockDir).Warn("removing stale vulnerability database update lock")
			if err := os.RemoveAll(lockDir); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("unable to remove stale update lock: %w", err)
			}
			continue
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("vulnerability database update is already in progress (lock %s): %w", lockDir, os.ErrExist)
		}
		time.Sleep(20 * time.Millisecond)
	}

	owner := lockOwner{PID: os.Getpid(), AcquiredAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if data, marshalErr := json.Marshal(owner); marshalErr == nil {
		if err := os.WriteFile(filepath.Join(lockDir, "owner.json"), data, 0o600); err != nil {
			_ = os.RemoveAll(lockDir)
			return fmt.Errorf("unable to record update lock owner: %w", err)
		}
	}

	defer func() {
		if err := os.RemoveAll(lockDir); err != nil {
			log.WithFields("lock", lockDir, "error", err).Warn("unable to release vulnerability database update lock")
		}
	}()
	return fn()
}

func (c curator) lockIsStale(lockDir string) bool {
	info, err := os.Stat(lockDir)
	if err != nil {
		return false
	}

	data, ownerErr := os.ReadFile(filepath.Join(lockDir, "owner.json"))
	if ownerErr == nil {
		var owner lockOwner
		if json.Unmarshal(data, &owner) == nil {
			if owner.PID > 0 && processAlive(owner.PID) {
				// A live owner always wins, regardless of how long a large
				// database download takes.
				return false
			}
			if owner.PID > 0 {
				return true
			}
		}
	}

	// A lock without a readable owner is stale after a generous multiple of
	// the acquisition timeout. This recovers from a crash before owner.json
	// was written.
	staleAfter := 30 * time.Minute
	if c.config.LockTimeout > staleAfter {
		staleAfter = c.config.LockTimeout * 2
	}
	if time.Since(info.ModTime()) > staleAfter {
		return true
	}
	return false
}
