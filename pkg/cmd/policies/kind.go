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
	"fmt"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/prevention_policies"
	"github.com/crowdstrike/gofalcon/falcon/client/response_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/strfmt"
)

// maxPageSize is the largest limit the combined policy endpoints accept.
const maxPageSize = int64(5000)

// queryParams holds the optional arguments of a combined policy query.
type queryParams struct {
	filter string
	sort   string
	limit  int64
	offset int64
}

// page is one page of policies returned by a combined query.
type page struct {
	policies []*policy
	total    int64
}

// policy is the part of a prevention or response policy that the commands
// work with. Both families use the same category and setting models, so the
// commands never need to know which family a policy came from. raw keeps the
// original API object for JSON output.
type policy struct {
	ID           string
	Name         string
	Description  string
	PlatformName string
	Enabled      bool
	Groups       []string
	Categories   []*models.PreventionCategoryRespV1
	Modified     *strfmt.DateTime

	raw any
}

// kind describes one policy family: its CLI noun, the kind written into
// export files, the gofalcon operation names used for error hints, and the
// client calls. The calls return the raw gofalcon error so the caller can
// wrap it with the matching operation name.
type kind struct {
	name    string
	docKind string

	queryOp  string
	getOp    string
	createOp string

	query  func(c *client.CrowdStrikeAPISpecification, q queryParams) (page, error)
	get    func(c *client.CrowdStrikeAPISpecification, ids []string) ([]*policy, error)
	create func(c *client.CrowdStrikeAPISpecification, req *models.PreventionCreatePolicyReqV1) ([]*policy, error)
}

var preventionKind = &kind{
	name:     "prevention",
	docKind:  "PreventionPolicy",
	queryOp:  "QueryCombinedPreventionPolicies",
	getOp:    "GetPreventionPolicies",
	createOp: "CreatePreventionPolicies",
	query: func(c *client.CrowdStrikeAPISpecification, q queryParams) (page, error) {
		p := prevention_policies.NewQueryCombinedPreventionPoliciesParams()
		p.Filter, p.Sort, p.Limit, p.Offset = q.params()
		resp, err := c.PreventionPolicies.QueryCombinedPreventionPolicies(p)
		if err != nil {
			return page{}, err
		}
		return preventionPage(resp.Payload), nil
	},
	get: func(c *client.CrowdStrikeAPISpecification, ids []string) ([]*policy, error) {
		p := prevention_policies.NewGetPreventionPoliciesParams()
		p.Ids = ids
		resp, err := c.PreventionPolicies.GetPreventionPolicies(p)
		if err != nil {
			return nil, err
		}
		return preventionPage(resp.Payload).policies, nil
	},
	create: func(c *client.CrowdStrikeAPISpecification, req *models.PreventionCreatePolicyReqV1) ([]*policy, error) {
		p := prevention_policies.NewCreatePreventionPoliciesParams()
		p.Body = &models.PreventionCreatePoliciesReqV1{Resources: []*models.PreventionCreatePolicyReqV1{req}}
		resp, err := c.PreventionPolicies.CreatePreventionPolicies(p)
		if err != nil {
			return nil, err
		}
		return preventionPage(resp.Payload).policies, nil
	},
}

var responseKind = &kind{
	name:     "response",
	docKind:  "ResponsePolicy",
	queryOp:  "QueryCombinedRTResponsePolicies",
	getOp:    "GetRTResponsePolicies",
	createOp: "CreateRTResponsePolicies",
	query: func(c *client.CrowdStrikeAPISpecification, q queryParams) (page, error) {
		p := response_policies.NewQueryCombinedRTResponsePoliciesParams()
		p.Filter, p.Sort, p.Limit, p.Offset = q.params()
		resp, err := c.ResponsePolicies.QueryCombinedRTResponsePolicies(p)
		if err != nil {
			return page{}, err
		}
		return responsePage(resp.Payload), nil
	},
	get: func(c *client.CrowdStrikeAPISpecification, ids []string) ([]*policy, error) {
		p := response_policies.NewGetRTResponsePoliciesParams()
		p.Ids = ids
		resp, err := c.ResponsePolicies.GetRTResponsePolicies(p)
		if err != nil {
			return nil, err
		}
		return responsePage(resp.Payload).policies, nil
	},
	create: func(c *client.CrowdStrikeAPISpecification, req *models.PreventionCreatePolicyReqV1) ([]*policy, error) {
		p := response_policies.NewCreateRTResponsePoliciesParams()
		p.Body = &models.RemoteResponseCreatePoliciesV1{Resources: []*models.RemoteResponseCreatePolicyReqV1{{
			Name:         req.Name,
			Description:  req.Description,
			PlatformName: req.PlatformName,
			Settings:     req.Settings,
		}}}
		resp, err := c.ResponsePolicies.CreateRTResponsePolicies(p)
		if err != nil {
			return nil, err
		}
		return responsePage(resp.Payload).policies, nil
	},
}

// kinds lists every policy family, in the order the subcommands are shown.
var kinds = []*kind{preventionKind, responseKind}

// kindByDocKind returns the family whose export files carry docKind.
func kindByDocKind(docKind string) *kind {
	for _, k := range kinds {
		if k.docKind == docKind {
			return k
		}
	}
	return nil
}

// params returns the query arguments as the pointers gofalcon expects,
// leaving filter and sort unset when they are empty.
func (q queryParams) params() (filter, sort *string, limit, offset *int64) {
	return cmdutil.StringPtr(q.filter), cmdutil.StringPtr(q.sort), &q.limit, &q.offset
}

func preventionPage(payload *models.PreventionRespV1) page {
	if payload == nil {
		return page{}
	}
	out := page{total: metaTotal(payload.Meta)}
	for _, p := range payload.Resources {
		if p == nil {
			continue
		}
		out.policies = append(out.policies, &policy{
			ID:           cmdutil.Deref(p.ID),
			Name:         cmdutil.Deref(p.Name),
			Description:  cmdutil.Deref(p.Description),
			PlatformName: cmdutil.Deref(p.PlatformName),
			Enabled:      cmdutil.Deref(p.Enabled),
			Groups:       groupNames(p.Groups),
			Categories:   p.PreventionSettings,
			Modified:     p.ModifiedTimestamp,
			raw:          p,
		})
	}
	return out
}

func responsePage(payload *models.RemoteResponseRespV1) page {
	if payload == nil {
		return page{}
	}
	out := page{total: metaTotal(payload.Meta)}
	for _, p := range payload.Resources {
		if p == nil {
			continue
		}
		out.policies = append(out.policies, &policy{
			ID:           cmdutil.Deref(p.ID),
			Name:         cmdutil.Deref(p.Name),
			Description:  cmdutil.Deref(p.Description),
			PlatformName: cmdutil.Deref(p.PlatformName),
			Enabled:      cmdutil.Deref(p.Enabled),
			Groups:       groupNames(p.Groups),
			Categories:   p.Settings,
			Modified:     p.ModifiedTimestamp,
			raw:          p,
		})
	}
	return out
}

func metaTotal(meta *models.MsaMetaInfo) int64 {
	if meta == nil || meta.Pagination == nil {
		return 0
	}
	return cmdutil.Deref(meta.Pagination.Total)
}

func groupNames(groups []*models.HostGroupsHostGroupV1) []string {
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		if g != nil {
			names = append(names, cmdutil.Deref(g.Name))
		}
	}
	return names
}

// listAll pages through every policy of family k that matches filter.
func listAll(c *client.CrowdStrikeAPISpecification, k *kind, filter string) ([]*policy, error) {
	var all []*policy
	for offset := int64(0); ; {
		pg, err := k.query(c, queryParams{filter: filter, limit: maxPageSize, offset: offset})
		if err != nil {
			return nil, cmdutil.HandleAPIError(err, k.queryOp)
		}
		all = append(all, pg.policies...)
		offset += int64(len(pg.policies))
		if len(pg.policies) == 0 || offset >= pg.total {
			return all, nil
		}
	}
}

// findByName returns the policies of family k whose name matches name,
// ignoring case. When platform is set, only that platform is searched.
func findByName(c *client.CrowdStrikeAPISpecification, k *kind, name, platform string) ([]*policy, error) {
	var filter string
	if platform != "" {
		// platform has already been checked against the fixed platform list,
		// so it is safe to put in a quoted FQL value.
		filter = fmt.Sprintf("platform_name:'%s'", platform)
	}
	all, err := listAll(c, k, filter)
	if err != nil {
		return nil, err
	}
	var matches []*policy
	for _, p := range all {
		if strings.EqualFold(p.Name, name) && (platform == "" || strings.EqualFold(p.PlatformName, platform)) {
			matches = append(matches, p)
		}
	}
	return matches, nil
}
