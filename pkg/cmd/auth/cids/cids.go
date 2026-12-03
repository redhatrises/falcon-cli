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

// Package cids implements 'falcon auth cids', which lists the Flight Control
// child CIDs visible to the parent-CID API client.
package cids

import (
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/mssp"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// pageSize is the number of child CIDs requested per QueryChildren page and
// per GetChildrenV2 batch.
const pageSize = int64(100)

type cidsOptions struct {
	Factory *factory.Factory

	Filter string
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdCIDs represents the auth cids command.
func NewCmdCIDs(f *factory.Factory) *cobra.Command {
	opts := &cidsOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "cids",
		Short: "List Flight Control child CIDs visible to this API client",
		Long: templates.LongDesc(`
			List the Falcon Flight Control (MSSP) child CIDs that the parent-CID
			API client can access. Use a CID from this list with --member-cid
			(or FALCON_MEMBER_CID) to run other commands against that child.

			This command always authenticates as the parent CID and ignores any
			configured member CID, so it works even when the member CID is wrong.
			Requires the "Flight Control: Read" API scope.
		`),
		Example: templates.Examples(`
			# List all child CIDs
			falcon auth cids

			# Look up a single child CID
			falcon auth cids --filter "cid:'0123456789abcdef0123456789abcdef'"

			# Find a child by name
			falcon auth cids --grep acme

			# Run a command against a child CID
			falcon fcs assets list --member-cid 0123456789abcdef0123456789abcdef
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runCIDs(opts)
		},
	}

	cmd.Flags().StringVar(&opts.Filter, "filter", "", "FQL filter expression; supported field: cid (e.g. \"cid:'<cid>'\")")
	cmd.Flags().StringVar(&opts.Sort, "sort", "", "Sort expression (default from API: \"last_modified_timestamp|desc\")")
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)

	return cmd
}

func runCIDs(opts *cidsOptions) error {
	if err := cmdutil.ValidateFQLFilter(opts.Filter); err != nil {
		return err
	}

	newClient := opts.Factory.ParentFalconClient
	if newClient == nil {
		newClient = opts.Factory.FalconClient
	}
	falconClient, err := newClient()
	if err != nil {
		return err
	}

	ids, err := queryAllChildIDs(falconClient, opts.Filter, opts.Sort)
	if err != nil {
		return err
	}

	children, err := getChildren(falconClient, ids)
	if err != nil {
		return err
	}

	def := &output.TableDefinition{
		Headers: []string{"CID", "NAME", "STATUS", "CHECKSUM", "PARENT_CID", "DOMAINS"},
		RowFunc: func(item any) []string {
			c, ok := item.(*models.DomainChildLink)
			if !ok || c == nil {
				return []string{"", "", "", "", "", ""}
			}
			return []string{
				cmdutil.Deref(c.ChildCid),
				c.Name,
				c.Status,
				cmdutil.Deref(c.Checksum),
				cmdutil.Deref(c.ChildOf),
				strings.Join(c.Domains, ","),
			}
		},
	}

	children = output.FilterAndSort(children, def, opts.Client.ToFilterOptions())

	printer := output.NewPrinter(output.Format(opts.Output), def, opts.Table.ToOutputTableOptions())
	return printer.Print(opts.Factory.IOStreams.Out, children)
}

// queryAllChildIDs pages through QueryChildren until every matching child
// CID has been returned.
func queryAllChildIDs(c *client.CrowdStrikeAPISpecification, filter, sort string) ([]string, error) {
	var ids []string
	for offset := int64(0); ; {
		params := mssp.NewQueryChildrenParams()
		params.Limit = cmdutil.Ptr(pageSize)
		params.Offset = cmdutil.Ptr(offset)
		params.Filter = cmdutil.StringPtr(filter)
		params.Sort = cmdutil.StringPtr(sort)

		resp, err := c.Mssp.QueryChildren(params)
		if err != nil {
			return nil, cmdutil.HandleAPIError(err, "QueryChildren")
		}

		var page []string
		var total int64
		if resp != nil && resp.Payload != nil {
			page = resp.Payload.Resources
			if m := resp.Payload.Meta; m != nil && m.Pagination != nil {
				total = cmdutil.Deref(m.Pagination.Total)
			}
		}
		ids = append(ids, page...)
		offset += int64(len(page))

		// An empty page also ends the loop, so a wrong or missing total
		// cannot make it spin forever.
		if len(page) == 0 || offset >= total {
			return ids, nil
		}
	}
}

// getChildren describes child CIDs with GetChildrenV2, in batches of pageSize.
func getChildren(c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.DomainChildLink, error) {
	children := []*models.DomainChildLink{}
	for start := 0; start < len(ids); start += int(pageSize) {
		end := min(start+int(pageSize), len(ids))

		params := mssp.NewGetChildrenV2Params()
		params.Body = &models.MsaspecIdsRequest{Ids: ids[start:end]}

		ok, multi, err := c.Mssp.GetChildrenV2(params)
		if err != nil {
			return nil, cmdutil.HandleAPIError(err, "GetChildrenV2")
		}

		var payload *models.DomainChildrenResponseV1
		switch {
		case ok != nil:
			payload = ok.Payload
		case multi != nil:
			payload = multi.Payload
		}
		if payload != nil {
			children = append(children, payload.Resources...)
		}
	}
	return children, nil
}
