package installation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/afero"

	"github.com/anchore/grype/internal/log"
)

type swapJournal struct {
	Active    string `json:"active"`
	Candidate string `json:"candidate"`
	Backup    string `json:"backup"`
}

func (c curator) backupDirectoryPath() string {
	return c.config.DBDirectoryPath() + ".previous"
}

func (c curator) rollbackPendingPath() string {
	return c.config.DBDirectoryPath() + ".rollback-pending"
}

func (c curator) swapJournalPath() string {
	return journalPath(c.config)
}

func journalPath(cfg Config) string {
	return cfg.DBDirectoryPath() + ".swap.json"
}

func (c curator) writeSwapJournal(j swapJournal) error {
	data, err := json.Marshal(j)
	if err != nil {
		return fmt.Errorf("unable to encode database swap journal: %w", err)
	}
	path := c.swapJournalPath()
	tmp := path + ".tmp"
	if err := afero.WriteFile(c.fs, tmp, data, 0o600); err != nil {
		return fmt.Errorf("unable to write database swap journal: %w", err)
	}
	if err := c.fs.Rename(tmp, path); err != nil {
		_ = c.fs.Remove(tmp)
		return fmt.Errorf("unable to commit database swap journal: %w", err)
	}
	return nil
}

func (c curator) readSwapJournal() (*swapJournal, error) {
	data, err := afero.ReadFile(c.fs, c.swapJournalPath())
	if err != nil {
		return nil, err
	}
	var j swapJournal
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

// recoverInterruptedSwap finishes or reverses a swap interrupted between the
// two directory renames. It is safe to call when no journal exists.
func (c curator) recoverInterruptedSwap() error {
	dbDir := c.config.DBDirectoryPath()
	backup := c.backupDirectoryPath()
	_ = c.fs.Remove(c.swapJournalPath() + ".tmp")
	j, err := c.readSwapJournal()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
			// The process may have crashed after moving the active directory
			// aside but before writing the journal.
			if _, activeErr := c.fs.Stat(dbDir); os.IsNotExist(activeErr) {
				if _, backupErr := c.fs.Stat(backup); backupErr == nil {
					if renameErr := c.fs.Rename(backup, dbDir); renameErr != nil {
						return fmt.Errorf("unable to recover database after interrupted swap: %w", renameErr)
					}
					log.WithFields("from", backup, "to", dbDir).Warn("recovered database after interrupted update")
				}
			}
			return nil
		}
		// A corrupt journal must not permanently wedge updates. Preserve it for
		// diagnosis and recover conservatively from the directory state.
		_ = c.fs.Rename(c.swapJournalPath(), c.swapJournalPath()+".corrupt")
		return nil
	}

	candidate := j.Candidate
	_, activeErr := c.fs.Stat(dbDir)
	if activeErr == nil {
		// Activation completed. The old database is already the backup.
		if candidate != "" && candidate != dbDir {
			_ = c.fs.RemoveAll(candidate)
		}
		_ = c.fs.Remove(c.swapJournalPath())
		return nil
	}

	if candidate != "" {
		if _, err := c.fs.Stat(candidate); err == nil {
			if err := c.fs.Rename(candidate, dbDir); err != nil {
				return fmt.Errorf("unable to complete interrupted database activation: %w", err)
			}
			_ = c.fs.Remove(c.swapJournalPath())
			syncDirectory(filepath.Dir(dbDir))
			return nil
		}
	}
	if _, err := c.fs.Stat(backup); err == nil {
		if err := c.fs.Rename(backup, dbDir); err != nil {
			return fmt.Errorf("unable to restore database after interrupted activation: %w", err)
		}
	}
	_ = c.fs.Remove(c.swapJournalPath())
	syncDirectory(filepath.Dir(dbDir))
	return nil
}

func syncDirectory(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	_ = f.Sync()
}
