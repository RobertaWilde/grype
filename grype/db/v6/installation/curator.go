package installation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/adrg/xdg"
	"github.com/hako/durafmt"
	"github.com/mholt/archives"
	"github.com/spf13/afero"
	"github.com/wagoodman/go-partybus"
	"github.com/wagoodman/go-progress"

	"github.com/anchore/clio"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	dbupdate "github.com/anchore/grype/grype/db/v6/update"
	"github.com/anchore/grype/grype/event"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/bus"
	"github.com/anchore/grype/internal/file"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/grype/internal/schemaver"
)

const lastUpdateCheckFileName = "last_update_check"

type monitor struct {
	*progress.AtomicStage
	downloadProgress completionMonitor
	importProgress   completionMonitor
	hydrateProgress  completionMonitor
}

type Config struct {
	DBRootDir string
	Debug     bool

	// validations
	ValidateAge             bool
	ValidateChecksum        bool
	MaxAllowedBuiltAge      time.Duration
	UpdateCheckMaxFrequency time.Duration

	// IncrementalEnabled allows delta payloads (delta.json + SQL change
	// script) to be applied to a staged copy of the active database.
	IncrementalEnabled bool

	// StrictConsistency rejects an update when the before/after probe match
	// set loses results without additions.
	StrictConsistency bool

	// ConsistencyVerifier compares the active database with the ready-to-
	// activate candidate. Returning an error aborts the update without changing
	// the active database.
	ConsistencyVerifier func(currentDBDir, candidateDBDir string) (*dbupdate.ConsistencyReport, error)

	// LockTimeout bounds how long an update waits for another process that is
	// already updating the database. Zero uses the default.
	LockTimeout time.Duration
}

func DefaultConfig(id clio.Identification) Config {
	return Config{
		DBRootDir:               filepath.Join(xdg.CacheHome, id.Name, "db"),
		ValidateAge:             true,
		ValidateChecksum:        true,
		MaxAllowedBuiltAge:      time.Hour * 24 * 5, // 5 days
		UpdateCheckMaxFrequency: 2 * time.Hour,      // 2 hours
		IncrementalEnabled:      true,
		StrictConsistency:       true,
		LockTimeout:             2 * time.Minute,
	}
}

func (c Config) DBFilePath() string {
	return filepath.Join(c.DBDirectoryPath(), db.VulnerabilityDBFileName)
}

func (c Config) DBDirectoryPath() string {
	return filepath.Join(c.DBRootDir, strconv.Itoa(db.ModelVersion))
}

type curator struct {
	fs       afero.Fs
	client   distribution.Client
	config   Config
	hydrator func(string) error
}

func NewCurator(cfg Config, downloader distribution.Client) (db.Curator, error) {
	return curator{
		fs:       afero.NewOsFs(),
		client:   downloader,
		config:   cfg,
		hydrator: db.Hydrater(),
	}, nil
}

func (c curator) Reader() (db.Reader, error) {
	status := c.Status()
	if err := status.Error; err != nil && errors.Is(err, db.ErrDBDoesNotExist) {
		return nil, fmt.Errorf("vulnerability database error: %w. Try 'grype db update'", err)
	}

	s, err := db.NewReader(
		db.Config{
			DBDirPath: c.config.DBDirectoryPath(),
			Debug:     c.config.Debug,
		},
	)
	if err != nil {
		return nil, err
	}

	m, err := s.GetDBMetadata()
	if err != nil {
		log.CloseAndLogError(s, c.config.DBDirectoryPath())
		return nil, fmt.Errorf("unable to get vulnerability store metadata: %w", err)
	}

	var currentDBSchemaVersion *schemaver.SchemaVer
	if m != nil {
		v := schemaver.New(m.Model, m.Revision, m.Addition)
		currentDBSchemaVersion = &v
	}

	doRehydrate, err := isRehydrationNeeded(c.fs, c.config.DBDirectoryPath(), currentDBSchemaVersion, schemaver.New(db.ModelVersion, db.Revision, db.Addition))
	if err != nil {
		log.CloseAndLogError(s, c.config.DBDirectoryPath())
		return nil, err
	}
	if doRehydrate {
		if err = s.Close(); err != nil {
			// DB connection may be in an inconsistent state -- we cannot continue
			return nil, fmt.Errorf("unable to close reader before rehydration: %w", err)
		}
		mon := newMonitor()

		mon.Set("rehydrating DB")
		log.Info("rehydrating DB")

		// we're not changing the source of the DB, so we just want to use any existing value.
		// if the source is empty/does not exist, it will be empty in the new metadata.
		var source string
		im, err := db.ReadImportMetadata(c.fs, c.config.DBDirectoryPath())
		if err == nil && im != nil {
			// ignore errors, as this is just a best-effort to get the source
			source = im.Source
		}

		// this is a condition where an old client imported a DB with additional capabilities than it can handle at hydration.
		// this could lead to missing indexes and degraded performance now that a newer client is running (that can handle these capabilities).
		// the only sensible thing to do is to rehydrate the existing DB to ensure indexes are up-to-date with the current client's capabilities.
		if err := c.hydrate(c.config.DBDirectoryPath(), source, mon); err != nil {
			log.WithFields("error", err).Warn("unable to rehydrate DB")
		}
		mon.Set("rehydrated")
		mon.SetCompleted()

		s, err = db.NewReader(
			db.Config{
				DBDirPath: c.config.DBDirectoryPath(),
				Debug:     c.config.Debug,
			},
		)
		if err != nil {
			return nil, fmt.Errorf("unable to create new reader after rehydration: %w", err)
		}
	}

	return s, nil
}

func (c curator) Status() vulnerability.ProviderStatus {
	dbFile := c.config.DBFilePath()
	d, validateErr := db.ReadDescription(dbFile)
	if validateErr != nil {
		return vulnerability.ProviderStatus{
			Path:  dbFile,
			Error: validateErr,
		}
	}
	if d == nil {
		return vulnerability.ProviderStatus{
			Path:  dbFile,
			Error: fmt.Errorf("database not found at %q", dbFile),
		}
	}

	validateErr = c.validateAge(d)
	_, checksumErr := c.validateIntegrity(d)
	if checksumErr != nil && c.config.ValidateChecksum {
		if validateErr != nil {
			validateErr = errors.Join(validateErr, checksumErr)
		} else {
			validateErr = checksumErr
		}
	}

	var source string
	im, readErr := db.ReadImportMetadata(c.fs, c.config.DBDirectoryPath())
	if readErr == nil && im != nil {
		// only make a best-effort to get the source
		source = im.Source
	}

	return vulnerability.ProviderStatus{
		Built:         d.Built.Time,
		SchemaVersion: d.SchemaVersion.String(),
		From:          source,
		Path:          dbFile,
		Error:         validateErr,
	}
}

// Delete removes the DB and metadata file for this specific schema.
func (c curator) Delete() error {
	return c.withUpdateLock(func() error {
		if err := c.recoverInterruptedSwap(); err != nil {
			return err
		}
		for _, path := range []string{
			c.config.DBDirectoryPath(),
			c.backupDirectoryPath(),
			c.swapJournalPath(),
			c.swapJournalPath() + ".tmp",
			c.swapJournalPath() + ".corrupt",
			c.rollbackPendingPath(),
		} {
			if err := c.fs.RemoveAll(path); err != nil {
				return fmt.Errorf("unable to remove %s: %w", path, err)
			}
		}
		return nil
	})
}

// Update the existing DB, returning an indication if any action was taken.
func (c curator) Update() (bool, error) {
	var updated bool
	err := c.withUpdateLock(func() error {
		var err error
		updated, err = c.updateUnlocked()
		return err
	})
	return updated, err
}

func (c curator) updateUnlocked() (bool, error) {
	if err := c.recoverInterruptedSwap(); err != nil {
		return false, err
	}

	current, err := db.ReadDescription(c.config.DBFilePath())
	if err != nil {
		// we should not warn if the DB does not exist, as this is a common first-run case... but other cases we
		// may care about, so warn in those cases.
		if !errors.Is(err, db.ErrDBDoesNotExist) {
			log.WithFields("error", err).Warn("unable to read current database metadata; continuing with update")
		}
		// downstream any non-existent DB should always be replaced with any best-candidate found
		current = nil
	} else {
		err = c.validateAge(current)
		if err != nil {
			// even if we are not allowed to check for an update, we should still attempt to update the DB if it is invalid
			log.WithFields("error", err).Warn("current database is invalid")
			current = nil
		}
	}

	if current != nil && !c.isUpdateCheckAllowed() {
		// we should not notify the user of an update check if the current configuration and state
		// indicates we are in a low-pass filter mode and the check frequency is too high.
		// this should appear to the user as if we never attempted to check for an update at all.
		return false, nil
	}

	update, err := c.update(current)
	if err != nil {
		return false, err
	}

	if update == nil {
		return false, nil
	}

	if current != nil {
		log.WithFields(
			"from", current.Built.String(),
			"to", update.Description.Built.String(),
			"version", update.Description.SchemaVersion,
		).Info("updated vulnerability DB")
		return true, nil
	}

	log.WithFields(
		"version", update.Description.SchemaVersion,
		"built", update.Description.Built.String(),
	).Info("installed new vulnerability DB")
	return true, nil
}

func (c curator) isUpdateCheckAllowed() bool {
	if c.config.UpdateCheckMaxFrequency == 0 {
		log.Trace("no max-frequency set for update check")
		return true
	}

	elapsed, err := c.durationSinceUpdateCheck()
	if err != nil {
		// we had an IO error (or similar) trying to read or parse the file, we should not block the update check.
		log.WithFields("error", err).Trace("unable to determine if update check is allowed")
		return true
	}
	if elapsed == nil {
		// there was no last check (this is a first run case), we should not block the update check.
		return true
	}

	return *elapsed > c.config.UpdateCheckMaxFrequency
}

func (c curator) update(current *db.Description) (*distribution.Archive, error) {
	mon := newMonitor()
	defer mon.SetCompleted()
	startTime := time.Now()

	mon.Set("checking for update")
	update, checkErr := c.client.IsUpdateAvailable(current)
	if checkErr != nil {
		// we want to continue even if we can't check for an update
		log.Warnf("unable to check for vulnerability database update")
		log.WithFields("error", checkErr).Debug("check for vulnerability update failed")
	}

	if update == nil {
		if checkErr == nil {
			// there was no update (or any issue while checking for an update)
			c.setLastSuccessfulUpdateCheck()
		}

		mon.Set("no update available")
		return nil, checkErr
	}

	log.Info("downloading new vulnerability DB")
	mon.Set("downloading")
	url, err := c.client.ResolveArchiveURL(*update)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve vulnerability DB URL: %w", err)
	}

	// Ensure parent of DBRootDir exists for the download client to create a temp dir within DBRootDir
	// This might be redundant if DBRootDir must already exist, but good for safety.
	if err := os.MkdirAll(c.config.DBRootDir, 0o700); err != nil {
		return nil, fmt.Errorf("unable to create db root dir %s for download: %w", c.config.DBRootDir, err)
	}

	dest, err := c.client.Download(url, c.config.DBRootDir, mon.downloadProgress.Manual)
	if err != nil {
		return nil, fmt.Errorf("unable to update vulnerability database: %w", err)
	}

	log.WithFields("url", url, "time", time.Since(startTime)).Info("downloaded vulnerability DB")

	mon.downloadProgress.SetCompleted()
	if err = c.activate(dest, url, mon); err != nil {
		log.Warnf("Failed to activate downloaded database from %s, attempting cleanup of temporary download directory.", dest)
		removeAllOrLog(c.fs, dest)
		return nil, fmt.Errorf("unable to activate new vulnerability database: %w", err)
	}

	mon.Set("updated")

	// only set the last successful update check if the update was successful
	c.setLastSuccessfulUpdateCheck()

	return update, nil
}

func isRehydrationNeeded(fs afero.Fs, dirPath string, currentDBVersion *schemaver.SchemaVer, currentClientVersion schemaver.SchemaVer) (bool, error) {
	if currentDBVersion == nil {
		// there is no DB to rehydrate
		return false, nil
	}

	importMetadata, err := db.ReadImportMetadata(fs, dirPath)
	if err != nil {
		return false, fmt.Errorf("unable to read import metadata: %w", err)
	}

	clientHydrationVersion, err := schemaver.Parse(importMetadata.ClientVersion)
	if err != nil {
		return false, fmt.Errorf("unable to parse client version from import metadata: %w", err)
	}

	hydratedWithOldClient := clientHydrationVersion.LessThanOrEqualTo(*currentDBVersion)
	haveNewerClient := clientHydrationVersion.LessThan(currentClientVersion)
	doRehydrate := hydratedWithOldClient && haveNewerClient

	msg := "DB rehydration not needed"
	if doRehydrate {
		msg = "DB rehydration needed"
	}

	log.WithFields("clientHydrationVersion", clientHydrationVersion, "currentDBVersion", currentDBVersion, "currentClientVersion", currentClientVersion).Trace(msg)

	if doRehydrate {
		// this is a condition where an old client imported a DB with additional capabilities than it can handle at hydration.
		// this could lead to missing indexes and degraded performance now that a newer client is running (that can handle these capabilities).
		// the only sensible thing to do is to rehydrate the existing DB to ensure indexes are up-to-date with the current client's capabilities.
		return true, nil
	}

	return false, nil
}

func (c curator) durationSinceUpdateCheck() (*time.Duration, error) {
	// open `$dbDir/last_update_check` file and read the timestamp and do now() - timestamp

	filePath := filepath.Join(c.config.DBDirectoryPath(), lastUpdateCheckFileName)

	if _, err := c.fs.Stat(filePath); os.IsNotExist(err) {
		log.Trace("first-run of DB update")
		return nil, nil
	}

	fh, err := c.fs.OpenFile(filePath, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("unable to read last update check timestamp: %w", err)
	}

	defer log.CloseAndLogError(fh, filePath)

	// read and parse rfc3339 timestamp
	var lastCheckStr string
	_, err = fmt.Fscanf(fh, "%s", &lastCheckStr)
	if err != nil {
		return nil, fmt.Errorf("unable to read last update check timestamp: %w", err)
	}

	lastCheck, err := time.Parse(time.RFC3339, lastCheckStr)
	if err != nil {
		return nil, fmt.Errorf("unable to parse last update check timestamp: %w", err)
	}

	if lastCheck.IsZero() {
		return nil, fmt.Errorf("empty update check timestamp")
	}

	elapsed := time.Since(lastCheck)
	return &elapsed, nil
}

func (c curator) setLastSuccessfulUpdateCheck() {
	// note: we should always assume the DB dir actually exists, otherwise let this operation fail (since having a DB
	// is a prerequisite for a successful update).

	filePath := filepath.Join(c.config.DBDirectoryPath(), lastUpdateCheckFileName)
	fh, err := c.fs.OpenFile(filePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		log.WithFields("error", err).Trace("unable to write last update check timestamp")
		return
	}

	defer log.CloseAndLogError(fh, filePath)

	_, _ = fmt.Fprintf(fh, "%s", time.Now().UTC().Format(time.RFC3339))
}

// Import takes a DB file path, archive file path, or URL and imports it into the final DB location.
func (c curator) Import(reference string) error {
	return c.withUpdateLock(func() error {
		return c.importUnlocked(reference)
	})
}

func (c curator) importUnlocked(reference string) error {
	if err := c.recoverInterruptedSwap(); err != nil {
		return err
	}

	mon := newMonitor()
	mon.Set("preparing")
	defer mon.SetCompleted()

	if err := os.MkdirAll(c.config.DBRootDir, 0o700); err != nil {
		return fmt.Errorf("unable to create db root dir: %w", err)
	}

	var tempDir, url string
	if isURL(reference) {
		log.Info("downloading new vulnerability DB")
		mon.Set("downloading")
		var err error

		tempDir, err = c.client.Download(reference, c.config.DBRootDir, mon.downloadProgress.Manual)
		if err != nil {
			return fmt.Errorf("unable to update vulnerability database: %w", err)
		}

		url = reference
	} else {
		// note: the temp directory is persisted upon download/validation/activation failure to allow for investigation
		var err error
		tempDir, err = os.MkdirTemp(c.config.DBRootDir, fmt.Sprintf("tmp-v%v-import", db.ModelVersion))
		if err != nil {
			return fmt.Errorf("unable to create db import temp dir: %w", err)
		}

		url = "manual import"

		if strings.HasSuffix(reference, ".db") {
			// this is a raw DB file, copy it to the temp dir
			log.Trace("copying DB")
			if err := file.CopyFile(afero.NewOsFs(), reference, filepath.Join(tempDir, db.VulnerabilityDBFileName)); err != nil {
				return fmt.Errorf("unable to copy DB file: %w", err)
			}
		} else {
			// assume it is an archive
			log.Info("unarchiving DB")
			err := unarchive(reference, tempDir)
			if err != nil {
				return err
			}
		}
	}

	mon.downloadProgress.SetCompleted()

	if err := c.activate(tempDir, url, mon); err != nil {
		removeAllOrLog(c.fs, tempDir)
		return err
	}

	mon.Set("imported")

	return nil
}

var urlPrefixPattern = regexp.MustCompile("^[a-zA-Z]+://")

func isURL(reference string) bool {
	return urlPrefixPattern.MatchString(reference)
}

// activate swaps over the downloaded db to the application directory, calculates the checksum, and records the checksums to a file.
func (c curator) activate(dbDirPath, url string, mon monitor) error {
	defer mon.SetCompleted()

	startTime := time.Now()
	activationDir, err := c.prepareActivationDir(dbDirPath, mon)
	if err != nil {
		return err
	}
	if err := c.hydrate(activationDir, url, mon); err != nil {
		return fmt.Errorf("failed to hydrate database: %w", err)
	}

	log.WithFields("time", time.Since(startTime)).Trace("hydrated db")
	startTime = time.Now()
	defer func() { log.WithFields("time", time.Since(startTime)).Trace("replaced db") }()

	if err := c.runConsistencyCheck(activationDir); err != nil {
		return err
	}

	mon.Set("activating")

	return c.replaceDB(activationDir)
}

// prepareActivationDir turns a downloaded/extracted payload directory into the
// directory that will be hydrated and activated. Delta payloads are applied to
// a staged copy of the active database; full payloads are checked before any
// migration runs. The active database is never modified here.
func (c curator) prepareActivationDir(payloadDir string, mon monitor) (string, error) {
	if dbupdate.HasDeltaPayload(payloadDir) {
		if !c.config.IncrementalEnabled {
			return "", fmt.Errorf("received an incremental delta update (%s) but incremental updates are disabled",
				filepath.Join(payloadDir, dbupdate.DeltaManifestFileName))
		}

		mon.Set("applying incremental update")
		log.Info("applying incremental database update")

		result, err := dbupdate.ApplyDelta(context.Background(), dbupdate.ApplyOptions{
			CurrentDBDir: c.config.DBDirectoryPath(),
			DeltaDir:     payloadDir,
			StagingRoot:  c.config.DBRootDir,
		})
		if err != nil {
			return "", fmt.Errorf("failed to apply incremental database update: %w", err)
		}

		log.WithFields(
			"statements", result.Statements,
			"from", result.Manifest.Base.String(),
			"to", result.Manifest.Target.String(),
		).Info("applied incremental database update")

		removeAllOrLog(c.fs, payloadDir)
		return result.StagedDBDir, nil
	}

	// Let hydration report malformed/empty payloads. The schema gate is for
	// databases that actually exist, and needs to run before AutoMigrate.
	if _, err := c.fs.Stat(filepath.Join(payloadDir, db.VulnerabilityDBFileName)); err != nil {
		return payloadDir, nil
	}

	mon.Set("validating database schema")
	report, err := dbupdate.InspectFullDatabase(payloadDir)
	if err != nil {
		return "", fmt.Errorf("database schema compatibility check failed: %w", err)
	}

	log.WithFields(
		"schema", report.Description.SchemaVersion.String(),
		"decision", report.Compatibility.Decision,
	).Info("database schema compatibility check passed")

	return payloadDir, nil
}

func (c curator) runConsistencyCheck(candidateDir string) error {
	if c.config.ConsistencyVerifier == nil {
		return nil
	}

	currentDir := c.config.DBDirectoryPath()
	if _, err := c.fs.Stat(filepath.Join(currentDir, db.VulnerabilityDBFileName)); err != nil {
		log.WithFields("error", err).Debug("skipping before/after match consistency check: no active database")
		return nil
	}

	report, err := c.config.ConsistencyVerifier(currentDir, candidateDir)
	if err != nil {
		return fmt.Errorf("match result consistency check failed: %w", err)
	}
	if report == nil {
		return nil
	}

	if report.ResultLoss {
		log.Warn(report.String())
		if c.config.StrictConsistency {
			return fmt.Errorf("match consistency regression rejected the update: %s", report.String())
		}
	} else {
		log.Info(report.String())
	}
	return nil
}

func (c curator) hydrate(dbDirPath, from string, mon monitor) error {
	if c.hydrator != nil {
		mon.Set("hydrating")
		if err := c.hydrator(dbDirPath); err != nil {
			return err
		}
	}
	mon.hydrateProgress.SetCompleted()

	mon.Set("hashing")

	doc, err := db.WriteImportMetadata(c.fs, dbDirPath, from)
	if err != nil {
		return fmt.Errorf("failed to write checksums file: %w", err)
	}

	log.WithFields("digest", doc.Digest).Trace("captured DB digest")

	return nil
}

// replaceDB atomically swaps over to the candidate directory while retaining
// the previous database for rollback. A journal makes an interrupted swap
// recoverable on the next update/rollback.
func (c curator) replaceDB(dbDirPath string) error {
	dbDir := c.config.DBDirectoryPath()
	if err := c.fs.MkdirAll(filepath.Dir(dbDir), 0o700); err != nil {
		return fmt.Errorf("unable to create db parent directory: %w", err)
	}
	if err := c.recoverInterruptedSwap(); err != nil {
		return err
	}

	if _, err := c.fs.Stat(dbDir); os.IsNotExist(err) {
		if err := c.fs.Rename(dbDirPath, dbDir); err != nil {
			return fmt.Errorf("failed to move database directory to activate: %w", err)
		}
		syncDirectory(filepath.Dir(dbDir))
		return nil
	}

	backup := c.backupDirectoryPath()
	if err := c.fs.RemoveAll(backup); err != nil {
		return fmt.Errorf("unable to remove previous database backup: %w", err)
	}

	journal := swapJournal{
		Active:    dbDir,
		Candidate: dbDirPath,
		Backup:    backup,
	}
	if err := c.writeSwapJournal(journal); err != nil {
		return err
	}

	if err := c.fs.Rename(dbDir, backup); err != nil {
		_ = c.fs.Remove(journalPath(c.config))
		return fmt.Errorf("failed to preserve existing database for rollback: %w", err)
	}
	if err := c.fs.Rename(dbDirPath, dbDir); err != nil {
		// The old database was moved aside; put it back before returning so a
		// failed update can never leave the installation without a database.
		if restoreErr := c.fs.Rename(backup, dbDir); restoreErr != nil {
			return fmt.Errorf("failed to activate database (%v) and rollback failed: %w", err, restoreErr)
		}
		_ = c.fs.Remove(journalPath(c.config))
		return fmt.Errorf("failed to move database directory to activate: %w", err)
	}

	_ = c.fs.Remove(journalPath(c.config))
	syncDirectory(filepath.Dir(dbDir))
	log.WithFields("from", dbDirPath, "to", dbDir, "backup", backup).Debug("activated database and retained previous version")
	return nil
}

// Rollback restores the previous database generation. The current database is
// retained as the new rollback point only after the restored database passes
// structural validation.
func (c curator) Rollback() error {
	return c.withUpdateLock(func() error {
		return c.rollbackUnlocked()
	})
}

func (c curator) rollbackUnlocked() error {
	_, activeBeforeErr := c.fs.Stat(c.config.DBDirectoryPath())
	if err := c.recoverInterruptedSwap(); err != nil {
		return err
	}
	if err := c.recoverPendingRollback(); err != nil {
		return err
	}
	if os.IsNotExist(activeBeforeErr) {
		if _, err := c.fs.Stat(c.config.DBDirectoryPath()); err == nil {
			// Recovery restored the only available generation; the rollback is
			// already complete.
			c.setLastSuccessfulUpdateCheck()
			return nil
		}
	}

	dbDir := c.config.DBDirectoryPath()
	backup := c.backupDirectoryPath()
	pending := c.rollbackPendingPath()

	if _, err := c.fs.Stat(backup); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no previous vulnerability database is available for rollback")
		}
		return fmt.Errorf("unable to access previous vulnerability database: %w", err)
	}
	if err := c.validateRollbackCandidate(backup); err != nil {
		return fmt.Errorf("previous vulnerability database is not usable: %w", err)
	}

	if _, err := c.fs.Stat(dbDir); err == nil {
		if err := c.fs.RemoveAll(pending); err != nil {
			return fmt.Errorf("unable to clear stale rollback staging directory: %w", err)
		}
		if err := c.fs.Rename(dbDir, pending); err != nil {
			return fmt.Errorf("unable to stage current database before rollback: %w", err)
		}
		if err := c.fs.Rename(backup, dbDir); err != nil {
			if restoreErr := c.fs.Rename(pending, dbDir); restoreErr != nil {
				return fmt.Errorf("unable to restore previous database (%v) and current database rollback failed: %w", err, restoreErr)
			}
			return fmt.Errorf("unable to activate previous database: %w", err)
		}
		if err := c.validateRollbackCandidate(dbDir); err != nil {
			_ = c.fs.Rename(dbDir, backup)
			_ = c.fs.Rename(pending, dbDir)
			return fmt.Errorf("restored database failed validation; original database was kept: %w", err)
		}
		if err := c.fs.Rename(pending, backup); err != nil {
			return fmt.Errorf("rollback succeeded but the current database could not be retained for redo: %w", err)
		}
	} else if err := c.fs.Rename(backup, dbDir); err != nil {
		return fmt.Errorf("unable to activate previous database: %w", err)
	}

	syncDirectory(filepath.Dir(dbDir))
	// Prevent an automatic scan update from immediately re-installing the
	// version the operator just rolled back.
	c.setLastSuccessfulUpdateCheck()
	log.WithFields("path", dbDir, "previous", backup).Info("rolled back vulnerability database")
	return nil
}

func (c curator) recoverPendingRollback() error {
	dbDir := c.config.DBDirectoryPath()
	backup := c.backupDirectoryPath()
	pending := c.rollbackPendingPath()

	if _, err := c.fs.Stat(pending); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("unable to inspect interrupted rollback state: %w", err)
	}

	if _, err := c.fs.Stat(dbDir); err == nil {
		if _, err := c.fs.Stat(backup); os.IsNotExist(err) {
			if err := c.fs.Rename(pending, backup); err != nil {
				return fmt.Errorf("unable to recover completed rollback: %w", err)
			}
		} else {
			_ = c.fs.RemoveAll(pending)
		}
		return nil
	}

	if _, err := c.fs.Stat(backup); err == nil {
		if err := c.fs.Rename(backup, dbDir); err != nil {
			return fmt.Errorf("unable to recover interrupted rollback: %w", err)
		}
		if err := c.fs.Rename(pending, backup); err != nil {
			return fmt.Errorf("unable to retain previous generation after rollback recovery: %w", err)
		}
		return nil
	}
	if err := c.fs.Rename(pending, dbDir); err != nil {
		return fmt.Errorf("unable to restore database after interrupted rollback: %w", err)
	}
	return nil
}

func (c curator) validateRollbackCandidate(dir string) error {
	dbFile := filepath.Join(dir, db.VulnerabilityDBFileName)
	if _, err := c.fs.Stat(dbFile); err != nil {
		return fmt.Errorf("database file is missing: %w", err)
	}
	if _, err := dbupdate.InspectFullDatabase(dir); err != nil {
		return err
	}
	if im, err := db.ReadImportMetadata(c.fs, dir); err == nil && im != nil {
		valid, actual, err := file.ValidateByHash(c.fs, dbFile, im.Digest)
		if err != nil {
			return fmt.Errorf("unable to validate database integrity: %w", err)
		}
		if !valid {
			return fmt.Errorf("database integrity check failed: expected %s, got %s", im.Digest, actual)
		}
	}
	return nil
}

// validateIntegrity checks that the disk checksum still matches the db payload
func (c curator) validateIntegrity(description *db.Description) (string, error) {
	dbFilePath := c.config.DBFilePath()

	// check that the disk checksum still matches the db payload
	if description == nil {
		return "", fmt.Errorf("database not found: %s", dbFilePath)
	}

	if description.SchemaVersion.Model != db.ModelVersion {
		return "", fmt.Errorf("unsupported database version: have=%d want=%d", description.SchemaVersion.Model, db.ModelVersion)
	}

	if _, err := c.fs.Stat(dbFilePath); err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("database does not exist: %s", dbFilePath)
		}
		return "", fmt.Errorf("failed to access database file: %w", err)
	}

	importMetadata, err := db.ReadImportMetadata(c.fs, filepath.Dir(dbFilePath))
	if err != nil {
		return "", err
	}

	valid, actualHash, err := file.ValidateByHash(c.fs, dbFilePath, importMetadata.Digest)
	if err != nil {
		return actualHash, err
	}
	if !valid {
		return actualHash, fmt.Errorf("bad db checksum (%s): %q vs %q", dbFilePath, importMetadata.Digest, actualHash)
	}

	return actualHash, nil
}

// validateAge ensures the vulnerability database has not passed
// the max allowed age, calculated from the time it was built until now.
func (c curator) validateAge(m *db.Description) error {
	if m == nil {
		return fmt.Errorf("no metadata to validate")
	}

	if !c.config.ValidateAge {
		return nil
	}

	// built time is defined in UTC,
	// we should compare it against UTC
	now := time.Now().UTC()

	age := now.Sub(m.Built.Time)
	if age > c.config.MaxAllowedBuiltAge {
		return fmt.Errorf("the vulnerability database was built %s ago (max allowed age is %s)", durafmt.ParseShort(age), durafmt.ParseShort(c.config.MaxAllowedBuiltAge))
	}

	return nil
}

func removeAllOrLog(fs afero.Fs, dir string) {
	if err := fs.RemoveAll(dir); err != nil {
		log.WithFields("error", err).Warnf("failed to remove path %q", dir)
	}
}

func unarchive(source, destination string) error {
	sourceFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer sourceFile.Close()

	format, stream, err := archives.Identify(context.Background(), source, sourceFile)
	if err != nil {
		return err
	}

	extractor, ok := format.(archives.Extractor)
	if !ok {
		return fmt.Errorf("unable to extract DB file, format not supported: %s", source)
	}

	root, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer root.Close()

	visitor := func(_ context.Context, file archives.FileInfo) error {
		if file.IsDir() || file.LinkTarget != "" {
			return nil
		}

		fileReader, err := file.Open()
		if err != nil {
			return err
		}
		defer fileReader.Close()

		filename := filepath.Clean(file.NameInArchive)

		outputFile, err := root.Create(filename)
		if err != nil {
			return err
		}
		defer outputFile.Close()

		_, err = io.Copy(outputFile, fileReader)

		return err
	}

	return extractor.Extract(context.Background(), stream, visitor)
}

func newMonitor() monitor {
	// let consumers know of a monitorable event (download + import stages)
	importProgress := progress.NewManual(1)
	stage := progress.NewAtomicStage("")
	downloadProgress := progress.NewManual(1)
	hydrateProgress := progress.NewManual(1)
	aggregateProgress := progress.NewAggregator(progress.DefaultStrategy, downloadProgress, hydrateProgress, importProgress)

	bus.Publish(partybus.Event{
		Type: event.UpdateVulnerabilityDatabase,
		Value: progress.StagedProgressable(&struct {
			progress.Stager
			progress.Progressable
		}{
			Stager:       progress.Stager(stage),
			Progressable: progress.Progressable(aggregateProgress),
		}),
	})

	return monitor{
		AtomicStage:      stage,
		downloadProgress: completionMonitor{downloadProgress},
		importProgress:   completionMonitor{importProgress},
		hydrateProgress:  completionMonitor{hydrateProgress},
	}
}

func (m monitor) SetCompleted() {
	m.downloadProgress.SetCompleted()
	m.importProgress.SetCompleted()
	m.hydrateProgress.SetCompleted()
}

// completionMonitor is a progressable that, when SetComplete() is called, will set the progress to the total size
type completionMonitor struct {
	*progress.Manual
}

func (m completionMonitor) SetCompleted() {
	m.Set(m.Size())
	m.Manual.SetCompleted()
}
