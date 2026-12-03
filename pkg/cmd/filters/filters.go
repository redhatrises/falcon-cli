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

// Package filters implements `falcon filters`, which documents the --where
// filter shorthand.
package filters

import (
	"fmt"

	"github.com/MakeNowJust/heredoc"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/utils"
	"github.com/spf13/cobra"
)

// guide is printed by `falcon filters`.
var guide = heredoc.Doc(`
	Filter shorthand (--where / -w)

	Every command that accepts --filter also accepts --where (-w), a friendlier
	syntax that is compiled to FQL (Falcon Query Language) before the request is
	sent. Repeat --where to add more conditions; all conditions must match (AND).

	Syntax

	  Field=value          field equals value            Field:'value'
	  Field=v1,v2          field equals any value (OR)   Field:['v1','v2']
	  Field__NOT=value     field does not equal value    Field:!'value'
	  Field__NOT=v1,v2     field equals none of values   Field:!['v1','v2']
	  Field__GT=value      greater than                  Field:>'value'
	  Field__GTE=value     greater than or equal         Field:>='value'
	  Field__LT=value      less than                     Field:<'value'
	  Field__LTE=value     less than or equal            Field:<='value'

	Operator suffixes are case-insensitive (__gte works too). GT, GTE, LT, and
	LTE take a single value.

	Field names are passed to the API unchanged, so use the FQL field names that
	the command's API documents (for example severity, cloud_provider,
	created_at). Only letters, digits, '_', '.', and '-' are allowed.

	Values are single-quoted for you; embedded quotes and backslashes are
	escaped. Leading and trailing spaces around values are trimmed.

	Relative times

	  A value of the form -<number><unit> is converted to an absolute UTC
	  RFC3339 timestamp counted back from now. Units: m (minutes), h (hours),
	  d (days), w (weeks). For example, -7d becomes the time seven days ago,
	  such as '2026-11-26T12:00:00Z'.

	Combining with --filter

	  --filter and --where can be used together. The result is
	  <filter>+<where terms>, and a --filter containing an OR (',') is
	  wrapped in parentheses first: (<filter>)+<where terms>.

	Examples

	  # High or critical findings
	  falcon fcs iom list --where severity=high,critical

	  # Findings on AWS that are not in us-east-1
	  falcon fcs iom list -w cloud_provider=aws -w region__NOT=us-east-1

	  # Findings created in the last seven days
	  falcon fcs iom list -w created_at__GTE=-7d

	  # Mix raw FQL with the shorthand
	  falcon fcs assets list --filter "cloud_provider:'aws'" -w region=us-east-1
`)

// NewCmdFilters returns the `falcon filters` command.
func NewCmdFilters(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "filters",
		Short: "Explain the --where filter shorthand",
		Long:  guide,
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprint(f.IOStreams.Out, guide)
			return err
		},
	}
	utils.DisableAuthCheck(cmd)
	return cmd
}
