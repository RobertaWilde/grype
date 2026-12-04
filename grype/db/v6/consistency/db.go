package consistency

import (
	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
)

func openReader(dbDir string) (v6.Reader, error) {
	return v6.NewReader(v6.Config{DBDirPath: dbDir})
}

func closeReader(reader v6.Reader) {
	if err := reader.Close(); err != nil {
		log.WithFields("error", err).Debug("unable to close consistency probe reader")
	}
}

func newProvider(reader v6.Reader) vulnerability.Provider {
	return v6.NewVulnerabilityProvider(reader)
}
