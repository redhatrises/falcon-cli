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
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/go-openapi/runtime"
	"github.com/spf13/cobra"
)

// newTestRoot builds a small command tree that mirrors falcon's: a root with
// a PersistentPreRunE, a command group, and leaves that fail in each way a
// real command can.
func newTestRoot(preRunErr error) *cobra.Command {
	root := &cobra.Command{
		Use: "falcon",
		PersistentPreRunE: func(*cobra.Command, []string) error {
			return preRunErr
		},
	}
	group := &cobra.Command{Use: "grp", Short: "A command group"}
	root.AddCommand(group)

	leaf := func(use string, err error) *cobra.Command {
		return &cobra.Command{
			Use:  use,
			Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return err },
		}
	}
	group.AddCommand(
		leaf("ok", nil),
		leaf("fail", errors.New("boom")),
		leaf("flagerr", cmdutil.FlagErrorf("--limit must be positive")),
		leaf("cancel", cmdutil.ErrCancel),
		leaf("unauthorized", falcon.HandleAPIError(runtime.NewAPIError("op", nil, 401), "query things")),
	)

	required := leaf("required", nil)
	required.Flags().String("name", "", "a required flag")
	_ = required.MarkFlagRequired("name")

	validated := leaf("validated", nil)
	validated.PreRunE = func(*cobra.Command, []string) error {
		return errors.New("invalid FQL filter")
	}
	group.AddCommand(required, validated)

	return root
}

func TestExecute(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		preRunErr error
		wantCode  int
		wantErr   string // substring of the single "Error:" line; empty means no output
		wantUsage bool
	}{
		{name: "success", args: []string{"grp", "ok"}, wantCode: exitOK},
		{name: "runtime error", args: []string{"grp", "fail"}, wantCode: exitError, wantErr: "boom"},
		{name: "flag error from RunE", args: []string{"grp", "flagerr"}, wantCode: exitUsage, wantErr: "--limit must be positive", wantUsage: true},
		{name: "cancel", args: []string{"grp", "cancel"}, wantCode: exitCancel},
		{name: "API 401", args: []string{"grp", "unauthorized"}, wantCode: exitAuth, wantErr: "authentication failed (HTTP 401)"},
		{name: "no credentials", args: []string{"grp", "ok"}, preRunErr: errNoCredentials, wantCode: exitAuth, wantErr: "Authentication is required"},
		{name: "pre-run failure is a runtime error", args: []string{"grp", "ok"}, preRunErr: errors.New("reading config file: bad yaml"), wantCode: exitError, wantErr: "bad yaml"},
		{name: "unknown flag", args: []string{"grp", "ok", "--bogus"}, wantCode: exitUsage, wantErr: "unknown flag: --bogus", wantUsage: true},
		{name: "unexpected argument", args: []string{"grp", "ok", "extra"}, wantCode: exitUsage, wantErr: "unknown command \"extra\"", wantUsage: true},
		{name: "missing required flag", args: []string{"grp", "required"}, wantCode: exitUsage, wantErr: "required flag(s) \"name\" not set", wantUsage: true},
		{name: "PreRunE validator", args: []string{"grp", "validated"}, wantCode: exitUsage, wantErr: "invalid FQL filter", wantUsage: true},
		{name: "unknown top-level command", args: []string{"nope"}, wantCode: exitUsage, wantErr: "unknown command \"nope\"", wantUsage: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			root := newTestRoot(tt.preRunErr)
			var stdout, stderr bytes.Buffer
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			root.SetArgs(tt.args)

			if got := execute(root, &stderr); got != tt.wantCode {
				t.Errorf("execute() = %d, want %d; stderr:\n%s", got, tt.wantCode, stderr.String())
			}

			out := stderr.String()
			if tt.wantErr == "" {
				if out != "" {
					t.Errorf("stderr = %q, want empty", out)
				}
				return
			}
			if n := strings.Count(out, "Error:"); n != 1 {
				t.Errorf("stderr has %d \"Error:\" lines, want 1:\n%s", n, out)
			}
			if !strings.Contains(out, tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", out, tt.wantErr)
			}
			if got := strings.Contains(out, "Usage:"); got != tt.wantUsage {
				t.Errorf("stderr shows usage = %v, want %v:\n%s", got, tt.wantUsage, out)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty: errors and usage go to stderr", stdout.String())
			}
		})
	}
}

// TestExecute_UsageNamesFailingCommand checks that a usage error prints the
// usage of the command that failed, not the root's.
func TestExecute_UsageNamesFailingCommand(t *testing.T) {
	t.Parallel()

	root := newTestRoot(nil)
	var stderr bytes.Buffer
	root.SetOut(&stderr)
	root.SetErr(&stderr)
	root.SetArgs([]string{"grp", "required"})

	execute(root, &stderr)

	if want := fmt.Sprintf("Usage:\n  %s", "falcon grp required"); !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}
