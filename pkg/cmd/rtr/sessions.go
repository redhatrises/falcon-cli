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

package rtr

import (
	"context"
	"fmt"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client/real_time_response"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdSessions represents the rtr sessions command group.
func NewCmdSessions(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sessions",
		Short: "View Real Time Response sessions",
		Long:  templates.LongDesc(`View the Real Time Response sessions created by this API client.`),
	}
	cmd.AddCommand(NewCmdSessionsList(f))
	return cmd
}

type sessionsListOptions struct {
	Factory *factory.Factory

	Filter string
	Limit  int64
	Offset int64
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdSessionsList represents the rtr sessions list command.
func NewCmdSessionsList(f *factory.Factory) *cobra.Command {
	opts := &sessionsListOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List Real Time Response sessions",
		Long: templates.LongDesc(`
			List Real Time Response sessions. The RTR API returns only the sessions
			created by the calling API client.`),
		Example: templates.Examples(`
			# List open sessions
			falcon rtr sessions list --filter "deleted_at:null"

			# List sessions queued for offline hosts
			falcon rtr sessions list --filter "offline_queued:true+deleted_at:null"
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSessionsList(cmd.Context(), opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddPaginationFlags(cmd, &opts.Limit, &opts.Offset, 100)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)

	return cmd
}

var sessionTableDef = &output.TableDefinition{
	Headers: []string{"ID", "DEVICE_ID", "HOSTNAME", "PLATFORM", "OFFLINE_QUEUED", "CREATED", "DELETED"},
	RowFunc: func(item any) []string {
		s, ok := item.(*models.DomainSession)
		if !ok || s == nil {
			return []string{"", "", "", "", "", "", ""}
		}
		return []string{
			cmdutil.Deref(s.ID),
			cmdutil.Deref(s.DeviceID),
			cmdutil.Deref(s.Hostname),
			s.PlatformName,
			strconv.FormatBool(cmdutil.Deref(s.OfflineQueued)),
			cmdutil.FormatDate(s.CreatedAt),
			cmdutil.FormatDate(s.DeletedAt),
		}
	},
}

func runSessionsList(ctx context.Context, opts *sessionsListOptions) error {
	falconClient, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	queryParams := real_time_response.NewRTRListAllSessionsParamsWithContext(ctx)
	queryParams.Limit = &opts.Limit
	queryParams.Offset = cmdutil.Ptr(strconv.FormatInt(opts.Offset, 10))
	queryParams.Filter = cmdutil.StringPtr(opts.Filter)
	queryParams.Sort = cmdutil.StringPtr(opts.Sort)

	queryResp, err := falconClient.RealTimeResponse.RTRListAllSessions(queryParams)
	if err != nil {
		return cmdutil.HandleAPIError(err, "RTRListAllSessions")
	}

	printer := output.NewPrinter(output.Format(opts.Output), sessionTableDef, opts.Table.ToOutputTableOptions())

	var ids []string
	if queryResp.Payload != nil {
		ids = queryResp.Payload.Resources
	}
	if len(ids) == 0 {
		return printer.Print(opts.Factory.IOStreams.Out, []*models.DomainSession{})
	}

	entityParams := real_time_response.NewRTRListSessionsParamsWithContext(ctx)
	entityParams.Body = &models.MsaIdsRequest{Ids: ids}

	entityResp, err := falconClient.RealTimeResponse.RTRListSessions(entityParams)
	if err != nil {
		return cmdutil.HandleAPIError(err, "RTRListSessions")
	}

	var sessions []*models.DomainSession
	if entityResp.Payload != nil {
		sessions = entityResp.Payload.Resources
	}
	sessions = output.FilterAndSort(sessions, sessionTableDef, opts.Client.ToFilterOptions())

	if err := printer.Print(opts.Factory.IOStreams.Out, sessions); err != nil {
		return fmt.Errorf("print sessions: %w", err)
	}
	return nil
}
