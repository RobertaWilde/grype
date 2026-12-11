package commands

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/anchore/clio"
	"github.com/anchore/grype/cmd/grype/cli/options"
	"github.com/anchore/grype/grype/db/v6/consistency"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	dbupdate "github.com/anchore/grype/grype/db/v6/update"
	"github.com/anchore/grype/internal/bus"
	"github.com/anchore/grype/internal/log"
)

type dbUpdateOptions struct {
	options.DatabaseCommand `yaml:",inline" mapstructure:",squash"`

	Incremental            bool `yaml:"incremental-update" json:"incremental-update" mapstructure:"incremental-update"`
	MatchConsistencyCheck  bool `yaml:"match-consistency-check" json:"match-consistency-check" mapstructure:"match-consistency-check"`
	StrictMatchConsistency bool `yaml:"strict-match-consistency" json:"strict-match-consistency" mapstructure:"strict-match-consistency"`
	Rollback               bool `yaml:"-" json:"-" mapstructure:"-"`
}

var _ clio.FlagAdder = (*dbUpdateOptions)(nil)

func (o *dbUpdateOptions) AddFlags(flags clio.FlagSet) {
	flags.BoolVarP(&o.Incremental, "incremental", "",
		"apply incremental delta updates when the distribution provides them; otherwise perform a full replacement")
	flags.BoolVarP(&o.MatchConsistencyCheck, "match-consistency-check", "",
		"compare match results on a fixed probe catalog before and after the update")
	flags.BoolVarP(&o.StrictMatchConsistency, "strict-match-consistency", "",
		"reject the update when the consistency check detects loss of previously matching results")
	flags.BoolVarP(&o.Rollback, "rollback", "",
		"restore the previous vulnerability database instead of checking for an update")
}

func DBUpdate(app clio.Application) *cobra.Command {
	opts := &dbUpdateOptions{
		DatabaseCommand:        *options.DefaultDatabaseCommand(app.ID()),
		Incremental:            true,
		MatchConsistencyCheck:  true,
		StrictMatchConsistency: true,
	}

	cmd := &cobra.Command{
		Use:   "update",
		Short: "Download and install the latest vulnerability database",
		Args:  cobra.ExactArgs(0),
		PreRunE: func(_ *cobra.Command, _ []string) error {
			// DB commands should not opt into the low-pass check filter
			opts.DB.MaxUpdateCheckFrequency = 0
			return nil
		},
		RunE: func(_ *cobra.Command, _ []string) error {
			return runDBUpdate(*opts)
		},
	}

	// prevent from being shown in the grype config
	type configWrapper struct {
		Hidden                   *dbUpdateOptions `json:"-" yaml:"-" mapstructure:"-"`
		*options.DatabaseCommand `yaml:",inline" mapstructure:",squash"`
	}

	return app.SetupCommand(cmd, &configWrapper{Hidden: opts, DatabaseCommand: &opts.DatabaseCommand})
}

func runDBUpdate(opts dbUpdateOptions) error {
	cfg := opts.ToClientConfig()
	// we need to have this set to true to force the update call to try to update
	// regardless of what the user provided in order for update checks to fail
	if !cfg.RequireUpdateCheck {
		log.Warn("overriding db update check")
		cfg.RequireUpdateCheck = true
	}
	client, err := distribution.NewClient(cfg)
	if err != nil {
		return fmt.Errorf("unable to create distribution client: %w", err)
	}
	curatorCfg := opts.ToCuratorConfig()
	curatorCfg.IncrementalEnabled = opts.Incremental
	curatorCfg.StrictConsistency = opts.StrictMatchConsistency
	if opts.MatchConsistencyCheck {
		curatorCfg.ConsistencyVerifier = func(currentDBDir, candidateDBDir string) (*dbupdate.ConsistencyReport, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			report, err := consistency.VerifyBeforeAfter(ctx, currentDBDir, candidateDBDir)
			if err != nil {
				log.WithFields("error", err).Warn("match result consistency check could not be completed")
				return nil, nil
			}
			return &report, nil
		}
	}

	c, err := installation.NewCurator(curatorCfg, client)
	if err != nil {
		return fmt.Errorf("unable to create curator: %w", err)
	}
	if opts.Rollback {
		if err := c.Rollback(); err != nil {
			return fmt.Errorf("unable to roll back vulnerability database: %w", err)
		}
		bus.Report("Vulnerability database rolled back to the previous version.\n")
		return nil
	}

	updated, err := c.Update()
	if err != nil {
		return fmt.Errorf("unable to update vulnerability database: %w", err)
	}

	result := "No vulnerability database update available\n"
	if updated {
		result = "Vulnerability database updated to latest version!\n"
	}

	log.Debugf("completed db update check with result: %s", result)

	bus.Report(result)

	return nil
}
