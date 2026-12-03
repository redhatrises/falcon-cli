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

// Package policies implements the endpoint prevention and response policy
// commands: list, get, export to a portable file, and import from one.
package policies

import (
	"fmt"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewPoliciesCmd represents the policies command group.
func NewPoliciesCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policies",
		Short: "Manage endpoint prevention and response policies",
		Long: templates.LongDesc(`
            Manage Falcon sensor prevention policies and Real Time Response policies.

            Policies can be exported to a YAML or JSON file that holds only portable
            settings, kept in version control, and imported into the same or another
            tenant as a new policy.

            For Falcon Cloud Security policy rules, use 'falcon fcs policies' instead.`),
		Example: templates.Examples(`
            # List Windows prevention policies
            falcon policies prevention list --filter "platform_name:'Windows'"

            # Export a prevention policy to a file
            falcon policies prevention export --name "Baseline" --platform Windows --file baseline.yaml

            # Import it as a new policy
            falcon policies prevention import --file baseline.yaml --name "Baseline (copy)"
        `),
	}

	for _, k := range kinds {
		cmd.AddCommand(newKindCmd(f, k))
	}
	return cmd
}

func newKindCmd(f *factory.Factory, k *kind) *cobra.Command {
	cmd := &cobra.Command{
		Use:   k.name,
		Short: fmt.Sprintf("Manage %s policies", k.title()),
		Long:  templates.LongDesc(fmt.Sprintf(`List, get, export and import %s policies.`, k.title())),
	}
	cmd.AddCommand(
		newCmdList(f, k),
		newCmdGet(f, k),
		newCmdExport(f, k),
		newCmdImport(f, k),
	)
	return cmd
}

// title is the human readable family name used in help and messages.
func (k *kind) title() string {
	if k == responseKind {
		return "Real Time Response"
	}
	return k.name
}

var policyTableDef = &output.TableDefinition{
	Headers: []string{"ID", "NAME", "PLATFORM", "ENABLED", "HOST_GROUPS", "MODIFIED", "DESCRIPTION"},
	RowFunc: func(item any) []string {
		p, ok := item.(*policy)
		if !ok || p == nil {
			return make([]string, 7)
		}
		return []string{
			p.ID,
			p.Name,
			p.PlatformName,
			fmt.Sprintf("%t", p.Enabled),
			strings.Join(p.Groups, ","),
			cmdutil.FormatDate(p.Modified),
			p.Description,
		}
	},
}

// printOptions holds the standard output flags shared by list and get.
type printOptions struct {
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

func (o *printOptions) addFlags(cmd *cobra.Command) {
	cmdutil.AddOutputFlag(cmd, &o.Output)
	cmdutil.AddTableFormattingFlags(cmd, &o.Table)
	cmdutil.AddClientFilterFlags(cmd, &o.Client)
}

// print renders policies as a table, or as the full API objects for the
// machine readable formats.
func (o *printOptions) print(f *factory.Factory, policies []*policy) error {
	policies = output.FilterAndSort(policies, policyTableDef, o.Client.ToFilterOptions())
	format := output.Format(o.Output)
	printer := output.NewPrinter(format, policyTableDef, o.Table.ToOutputTableOptions())
	if format == output.FormatTable || format == "" {
		return printer.Print(f.IOStreams.Out, policies)
	}
	raws := make([]any, len(policies))
	for i, p := range policies {
		raws[i] = p.raw
	}
	return printer.Print(f.IOStreams.Out, raws)
}

type listOptions struct {
	printOptions

	Filter string
	Limit  int64
	Offset int64
	Sort   string
}

func newCmdList(f *factory.Factory, k *kind) *cobra.Command {
	opts := &listOptions{}

	cmd := &cobra.Command{
		Use:   "list",
		Short: fmt.Sprintf("List %s policies", k.title()),
		Long:  templates.LongDesc(fmt.Sprintf(`List %s policies, with their settings available in JSON output.`, k.title())),
		Example: templates.Examples(fmt.Sprintf(`
            # List all %[1]s policies
            falcon policies %[1]s list

            # List enabled Linux policies as JSON
            falcon policies %[1]s list --filter "platform_name:'Linux'+enabled:true" --output json
        `, k.name)),
		RunE: func(_ *cobra.Command, _ []string) error {
			return runList(f, k, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddPaginationFlags(cmd, &opts.Limit, &opts.Offset, 100)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	opts.addFlags(cmd)
	return cmd
}

func runList(f *factory.Factory, k *kind, opts *listOptions) error {
	if opts.Limit < 1 || opts.Limit > maxPageSize {
		return fmt.Errorf("--limit must be between 1 and %d", maxPageSize)
	}

	c, err := f.FalconClient()
	if err != nil {
		return err
	}

	pg, err := k.query(c, queryParams{filter: opts.Filter, sort: opts.Sort, limit: opts.Limit, offset: opts.Offset})
	if err != nil {
		return cmdutil.HandleAPIError(err, k.queryOp)
	}
	return opts.print(f, pg.policies)
}

func newCmdGet(f *factory.Factory, k *kind) *cobra.Command {
	opts := &printOptions{}
	var ids []string

	cmd := &cobra.Command{
		Use:   "get",
		Short: fmt.Sprintf("Get %s policies by ID", k.title()),
		Long:  templates.LongDesc(fmt.Sprintf(`Get one or more %s policies by ID.`, k.title())),
		Example: templates.Examples(fmt.Sprintf(`
            # Get a policy with all of its settings
            falcon policies %s get --ids <id> --output json
        `, k.name)),
		RunE: func(_ *cobra.Command, _ []string) error {
			c, err := f.FalconClient()
			if err != nil {
				return err
			}
			policies, err := k.get(c, ids)
			if err != nil {
				return cmdutil.HandleAPIError(err, k.getOp)
			}
			return opts.print(f, policies)
		},
	}

	cmdutil.AddIDsFlag(cmd, &ids, true)
	opts.addFlags(cmd)
	return cmd
}
