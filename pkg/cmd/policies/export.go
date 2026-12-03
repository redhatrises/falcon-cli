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

package policies

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type exportOptions struct {
	ID       string
	Name     string
	Platform string
	File     string
	Format   string
}

func newCmdExport(f *factory.Factory, k *kind) *cobra.Command {
	opts := &exportOptions{}

	cmd := &cobra.Command{
		Use:   "export",
		Short: fmt.Sprintf("Export a %s policy to a YAML or JSON file", k.title()),
		Long: templates.LongDesc(fmt.Sprintf(`
            Export the portable settings of a %s policy.

            The file holds the policy name, description, platform and settings,
            under a header with the file kind (%s) and schema version (%s).
            IDs, timestamps, authors, enabled state, host groups and other
            tenant-specific data are left out, so the file can be kept in version
            control and imported into any tenant with 'falcon policies %s import'.

            The format is taken from --format, then from the file extension,
            and is YAML otherwise. Without --file the policy is written to stdout.`,
			k.title(), k.docKind, apiVersion, k.name)),
		Example: templates.Examples(fmt.Sprintf(`
            # Export a policy by ID to stdout
            falcon policies %[1]s export --id <id>

            # Export a policy by name to a JSON file
            falcon policies %[1]s export --name "Baseline" --platform Windows --file baseline.json
        `, k.name)),
		RunE: func(_ *cobra.Command, _ []string) error {
			return runExport(f, k, opts)
		},
	}

	cmd.Flags().StringVar(&opts.ID, "id", "", "ID of the policy to export")
	cmd.Flags().StringVar(&opts.Name, "name", "", "Name of the policy to export (case-insensitive)")
	cmd.Flags().StringVar(&opts.Platform, "platform", "", "Platform to search when using --name: Windows, Mac or Linux")
	cmd.Flags().StringVar(&opts.File, "file", "", "File to write (default: stdout)")
	cmd.Flags().StringVar(&opts.Format, "format", "", "File format: yaml or json (default: from the file extension, else yaml)")
	cmd.MarkFlagsMutuallyExclusive("id", "name")
	cmd.MarkFlagsOneRequired("id", "name")
	return cmd
}

func runExport(f *factory.Factory, k *kind, opts *exportOptions) error {
	format, err := exportFormat(opts.Format, opts.File)
	if err != nil {
		return err
	}
	platform, err := platformFlag(opts.Platform)
	if err != nil {
		return err
	}

	c, err := f.FalconClient()
	if err != nil {
		return err
	}

	p, err := selectPolicy(c, k, opts.ID, opts.Name, platform)
	if err != nil {
		return err
	}

	doc, err := newDocument(k, p)
	if err != nil {
		return fmt.Errorf("export policy %q: %w", p.Name, err)
	}
	data, err := encode(doc, format)
	if err != nil {
		return fmt.Errorf("export policy %q: %w", p.Name, err)
	}

	if opts.File == "" {
		_, err = f.IOStreams.Out.Write(data)
		return err
	}
	// Policy files hold no secrets and are meant to be committed and shared.
	if err := os.WriteFile(opts.File, data, 0o644); err != nil { //nolint:gosec // see comment above
		return fmt.Errorf("write %s: %w", opts.File, err)
	}
	fmt.Fprintf(f.IOStreams.ErrOut, "Exported %s policy %q (%s) to %s\n", k.name, p.Name, p.PlatformName, opts.File)
	return nil
}

// selectPolicy fetches the policy to export by ID, or by name when id is empty.
func selectPolicy(c *client.CrowdStrikeAPISpecification, k *kind, id, name, platform string) (*policy, error) {
	if id != "" {
		found, err := k.get(c, []string{id})
		if err != nil {
			return nil, cmdutil.HandleAPIError(err, k.getOp)
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("no %s policy with ID %q", k.name, id)
		}
		return found[0], nil
	}

	found, err := findByName(c, k, name, platform)
	if err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no %s policy named %q", k.name, name)
	case 1:
		// The combined query already returns full settings, so no second call is needed.
		return found[0], nil
	default:
		matches := make([]string, len(found))
		for i, p := range found {
			matches[i] = fmt.Sprintf("%s (%s)", p.PlatformName, p.ID)
		}
		return nil, fmt.Errorf("%d %s policies are named %q: %s\n  Use --platform or --id to pick one",
			len(found), k.name, name, strings.Join(matches, ", "))
	}
}

// exportFormat picks the output format from the flag, then the file extension.
func exportFormat(flag, file string) (string, error) {
	switch strings.ToLower(flag) {
	case "yaml", "yml":
		return "yaml", nil
	case "json":
		return "json", nil
	case "":
	default:
		return "", fmt.Errorf("--format %q is not supported: use yaml or json", flag)
	}
	if strings.EqualFold(filepath.Ext(file), ".json") {
		return "json", nil
	}
	return "yaml", nil
}

// platformFlag validates an optional --platform value and returns its API spelling.
func platformFlag(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	p := canonicalPlatform(v)
	if p == "" {
		return "", errors.New("--platform must be one of " + strings.Join(platforms, ", "))
	}
	return p, nil
}
