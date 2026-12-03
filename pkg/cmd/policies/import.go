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
	"io"
	"os"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// maxFileSize caps how much of a policy file is read; real exports are a few KB.
const maxFileSize = 4 << 20

type importOptions struct {
	File   string
	Name   string
	DryRun bool
}

func newCmdImport(f *factory.Factory, k *kind) *cobra.Command {
	opts := &importOptions{}

	cmd := &cobra.Command{
		Use:   "import",
		Short: fmt.Sprintf("Create a %s policy from an exported file", k.title()),
		Long: templates.LongDesc(fmt.Sprintf(`
            Create a new %s policy from a file written by 'falcon policies %s export'.

            The file is checked before any API call: the kind must be %s, the
            schema version must be %s, and the name, platform and settings must
            be present and well formed.

            Import only creates policies. If a %s policy with the same name
            already exists on the same platform, the command fails and changes
            nothing; use --name to import under a different name. Import does not
            enable the policy or assign host groups, so the new policy does not
            apply to any host until you do so.

            Use --dry-run to validate the file and check for a name conflict
            without creating anything.`,
			k.title(), k.name, k.docKind, apiVersion, k.name)),
		Example: templates.Examples(fmt.Sprintf(`
            # Create a policy from a file
            falcon policies %[1]s import --file baseline.yaml

            # Create it under a different name
            falcon policies %[1]s import --file baseline.yaml --name "Baseline (staging)"

            # Validate the file and check the name without creating anything
            falcon policies %[1]s import --file baseline.yaml --dry-run

            # Read the file from stdin
            falcon policies %[1]s export --id <id> | falcon policies %[1]s import --file - --name "Copy"
        `, k.name)),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("name") && opts.Name == "" {
				return errors.New("--name must not be empty")
			}
			return runImport(f, k, opts)
		},
	}

	cmd.Flags().StringVar(&opts.File, "file", "", "Policy file to import, or - for stdin")
	cmd.Flags().StringVar(&opts.Name, "name", "", "Name for the new policy (default: the name in the file)")
	cmd.Flags().BoolVar(&opts.DryRun, "dry-run", false, "Validate the file and check for a name conflict without creating the policy")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func runImport(f *factory.Factory, k *kind, opts *importOptions) error {
	doc, err := readDocument(f, opts.File)
	if err != nil {
		return err
	}
	if opts.Name != "" {
		doc.Metadata.Name = opts.Name
	}
	if err := doc.validate(k); err != nil {
		return err
	}
	req, err := doc.createRequest()
	if err != nil {
		return err
	}
	name, platform := *req.Name, *req.PlatformName

	c, err := f.FalconClient()
	if err != nil {
		return err
	}

	existing, err := findByName(c, k, name, platform)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return fmt.Errorf("a %s policy named %q already exists on %s (ID %s)\n"+
			"  Import does not overwrite existing policies. Use --name to import under a different name",
			k.name, existing[0].Name, platform, existing[0].ID)
	}

	if opts.DryRun {
		fmt.Fprintf(f.IOStreams.Out, "Dry run: would create %s policy %q (%s) with %d setting(s)\n",
			k.name, name, platform, len(req.Settings))
		return nil
	}

	created, err := k.create(c, req)
	if err != nil {
		return cmdutil.HandleAPIError(err, k.createOp)
	}
	id := ""
	if len(created) > 0 {
		id = created[0].ID
	}
	fmt.Fprintf(f.IOStreams.Out, "Created %s policy %q (%s): %s\n", k.name, name, platform, id)
	fmt.Fprintln(f.IOStreams.ErrOut, "Host groups are not assigned by import; assign them and enable the policy in the Falcon console.")
	return nil
}

// readDocument reads and parses a policy file, or stdin when path is "-".
func readDocument(f *factory.Factory, path string) (*document, error) {
	var r io.Reader
	if path == "-" {
		r = f.IOStreams.In
	} else {
		file, err := os.Open(path) //nolint:gosec // the user names the file to import
		if err != nil {
			return nil, fmt.Errorf("open policy file: %w", err)
		}
		defer file.Close()
		r = file
	}
	data, err := io.ReadAll(io.LimitReader(r, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("policy file is larger than %d bytes", maxFileSize)
	}
	return decode(data)
}
