// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/MakeNowJust/heredoc"
	"github.com/crowdstrike/falcon-cli/internal/version"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/root"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/utils"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// Exit codes returned by Run.
const (
	exitOK     = 0
	exitError  = 1 // the command ran and failed
	exitUsage  = 2 // bad flag, argument or subcommand
	exitCancel = 3 // the user cancelled, e.g. Ctrl-C at a prompt
	exitAuth   = 4 // no credentials, or the API rejected them
)

// errNoCredentials is returned when a command that needs the Falcon API runs
// without a client ID and secret.
var errNoCredentials = errors.New(strings.TrimSpace(heredoc.Doc(`
	Authentication is required for this command. Please use 'falcon auth config' to configure your credentials.

	For more information, run: 'falcon auth config --help'
	`)))

// runtimeError marks an error returned once a command started running, as
// opposed to one Cobra raised while parsing flags and arguments.
type runtimeError struct{ err error }

func (e *runtimeError) Error() string { return e.err.Error() }

func (e *runtimeError) Unwrap() error { return e.err }

// Run runs the falcon command named by os.Args, prints any error once to
// stderr, and returns the process exit code.
func Run() int {
	cmdFactory := factory.New(version.Version)
	rootCmd := root.NewCmdRoot(cmdFactory, version.Version)

	cfg, err := cmdFactory.Config()

	stderr := cmdFactory.IOStreams.ErrOut
	if err != nil {
		fmt.Fprintf(stderr, "Error loading config: %v", err)
	}

	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		err := initConfig(cmd)
		if err != nil {
			return err
		}

		if err = viper.GetViper().BindPFlags(cmd.PersistentFlags()); err != nil {
			return fmt.Errorf("binding flags to viper: %w", err)
		}

		//Do auth check if the command requires authentication
		if utils.IsAuthCheckEnabled(cmd) && !utils.CheckAuth(cfg) {
			return errNoCredentials
		}

		setupLogging(stderr, viper.GetBool("verbose"))

		return nil
	}

	return execute(rootCmd, stderr)
}

// execute runs rootCmd, writes any error to stderr and returns the exit code.
// It takes over error printing from Cobra, which would otherwise print the
// usage text after every error, including API failures.
func execute(rootCmd *cobra.Command, stderr io.Writer) int {
	markRuntimeErrors(rootCmd)

	cmd, err := rootCmd.ExecuteC()
	if err == nil {
		return exitOK
	}

	var flagErr *cmdutil.FlagError
	var rtErr *runtimeError
	switch {
	case errors.Is(err, cmdutil.ErrCancel):
		return exitCancel
	case errors.Is(err, errNoCredentials), errors.Is(err, falcon.ErrUnauthorized):
		fmt.Fprintln(stderr, "Error:", err)
		return exitAuth
	case errors.As(err, &flagErr), !errors.As(err, &rtErr):
		// Cobra's own flag, argument and subcommand errors carry no marker.
		fmt.Fprintf(stderr, "Error: %v\n\n%s", err, cmd.UsageString())
		return exitUsage
	default:
		fmt.Fprintln(stderr, "Error:", err)
		return exitError
	}
}

// markRuntimeErrors silences Cobra's error and usage output on cmd and its
// subcommands, and wraps their RunE and PersistentPreRunE so that the errors
// they return are runtimeErrors. An error without the mark came from Cobra's
// flag, argument or required-flag checks (or a PreRunE flag validator), and
// is a usage error.
func markRuntimeErrors(cmd *cobra.Command) {
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.RunE = markErrors(cmd.RunE)
	cmd.PersistentPreRunE = markErrors(cmd.PersistentPreRunE)
	for _, c := range cmd.Commands() {
		markRuntimeErrors(c)
	}
}

func markErrors(fn func(*cobra.Command, []string) error) func(*cobra.Command, []string) error {
	if fn == nil {
		return nil
	}
	return func(cmd *cobra.Command, args []string) error {
		if err := fn(cmd, args); err != nil {
			return &runtimeError{err: err}
		}
		return nil
	}
}

// setupLogging makes a text handler on w the default slog logger, at debug
// level when verbose is set and info level otherwise. The default logger also
// receives gofalcon's retry and rate-limit messages.
func setupLogging(w io.Writer, verbose bool) {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})))
	slog.Debug("debug logging enabled")
}

func initConfig(cmd *cobra.Command) error {
	v := viper.GetViper()

	// Enable FALCON_* env vars and bind the global, unprefixed keys before
	// reading any of them, so --config/FALCON_CONFIG can pick the file and
	// --verbose works on every subcommand. Cobra has already merged the
	// root's persistent flags into cmd.Flags().
	v.SetEnvPrefix("falcon")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()

	for _, name := range []string{"config", "verbose"} {
		if err := v.BindPFlag(name, cmd.Flags().Lookup(name)); err != nil {
			return fmt.Errorf("binding --%s flag: %w", name, err)
		}
	}

	if cfgFile := v.GetString("config"); cfgFile != "" {
		// Use the file named by --config or FALCON_CONFIG. Viper infers the
		// format from the extension, so default to YAML when there is none.
		v.SetConfigFile(cfgFile)
		if filepath.Ext(cfgFile) == "" {
			v.SetConfigType("yaml")
		}
	} else {
		// Find home directory.
		home, err := os.UserHomeDir()
		cobra.CheckErr(err)

		falconHome := fmt.Sprintf("%s/.falcon", home)
		// Search config in home directory with name "falcon" (without extension).
		v.AddConfigPath(falconHome)
		v.SetConfigType("yaml")
		v.SetConfigName("config")
	}

	if err := v.ReadInConfig(); err != nil {
		var cfgErr viper.ConfigFileNotFoundError
		if !errors.As(err, &cfgErr) {
			return fmt.Errorf("reading config file: %w", err)
		}
	}

	config.ConfigFile = v.ConfigFileUsed()

	return bindFlags(cmd, v)
}

// bindFlags binds the flags to the viper config.
func bindFlags(cmd *cobra.Command, v *viper.Viper) error {
	err := v.BindPFlag("profile", cmd.Flags().Lookup("profile"))
	if err != nil {
		return err
	}

	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Name == "profile" {
			err := v.BindEnv(f.Name, "FALCON_PROFILE")

			if err != nil {
				return
			}
		}

		// change the flag name to snake_case
		viperKey := strings.ReplaceAll(f.Name, "-", "_")

		// add the profile flag in front of the viper key
		viperKey = fmt.Sprintf("%s.%s", v.GetString("profile"), viperKey)

		err = v.BindPFlag(viperKey, f)
		if err != nil {
			fmt.Printf("Error binding flag %s: %v", f.Name, err)
		}

		// bind env var over the new viper key (profile.flag)
		err = v.BindEnv(viperKey, fmt.Sprintf("FALCON_%s", strings.ToUpper(f.Name)))
		if err != nil {
			fmt.Printf("Error binding env var %s: %v", f.Name, err)
		}
	})

	return nil
}
