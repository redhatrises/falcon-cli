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

package e2e_test

import (
	"encoding/json"
	"net/http"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	rulesQueryPath    = "/cloud-policies/queries/rules/v1"
	rulesEntitiesPath = "/cloud-policies/entities/rules/v1"
	overridesPath     = "/cloud-policies/entities/rule-overrides/v1"
	imagePoliciesPath = "/container-security/entities/image-assessment-policies/v1"
)

// decodeBody unmarshals a recorded JSON request body.
func decodeBody(body string) map[string]any {
	GinkgoHelper()
	var m map[string]any
	Expect(json.Unmarshal([]byte(body), &m)).To(Succeed(), body)
	return m
}

var _ = Describe("falcon fcs policies", Label("fcs", "policies"), func() {

	Describe("rules list", func() {
		routes := []route{
			{method: http.MethodGet, prefix: rulesQueryPath, fixture: "policy_rules_query.json"},
			{method: http.MethodGet, prefix: rulesEntitiesPath, fixture: "policy_rules.json"},
		}

		It("renders rules with mapped severity labels", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "rules", "list",
				"--columns", "short_code,severity,provider,origin,resource_types,cloneable,visible")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"SHORT_CODE", "SEVERITY", "PROVIDER", "ORIGIN", "RESOURCE_TYPES", "CLONEABLE", "VISIBLE"},
				[]string{"1042", "High", "AWS", "Default", "AWS::S3::Bucket", "true", "true"},
				[]string{"50001", "Critical", "Azure", "Custom", "Microsoft.Storage/storageAccounts", "false", "true"},
			)
		})

		It("fetches the IDs returned by the query", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "rules", "list",
				"--filter", "rule_origin:'Custom'", "--sort", "rule_name.asc", "--limit", "2")
			Expect(err).NotTo(HaveOccurred(), out)
			reqs := log.all()
			Expect(reqs).To(HaveLen(2))
			Expect(reqs[0].path).To(Equal(rulesQueryPath))
			Expect(reqs[0].query.Get("filter")).To(Equal("rule_origin:'Custom'"))
			Expect(reqs[0].query.Get("sort")).To(Equal("rule_name.asc"))
			Expect(reqs[0].query.Get("limit")).To(Equal("2"))
			Expect(reqs[1].path).To(Equal(rulesEntitiesPath))
			Expect(reqs[1].query["ids"]).To(ConsistOf(
				"7c9e6679-7425-40de-944b-e07fc1f90ae7", "9b2f1e7d-1c3a-4e5b-8d6f-0a1b2c3d4e5f"))
		})

		It("skips the entity lookup when the query is empty", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodGet, prefix: rulesQueryPath, fixture: "meta_only.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "rules", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("null\n"))
			Expect(log.all()).To(HaveLen(1))
		})

		It("outputs parseable JSON", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "rules", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("name", "S3 bucket without default encryption"))
		})
	})

	Describe("rules get / create / update / delete", func() {
		It("gets a rule by ID", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodGet, prefix: rulesEntitiesPath, fixture: "policy_rule_single.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "rules", "get",
				"--ids", "9b2f1e7d-1c3a-4e5b-8d6f-0a1b2c3d4e5f", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(1))
			Expect(items[0]).To(HaveKeyWithValue("origin", "Custom"))
			Expect(log.last().query["ids"]).To(Equal([]string{"9b2f1e7d-1c3a-4e5b-8d6f-0a1b2c3d4e5f"}))

			out, err = runFCS(f, stdout, "policies", "rules", "get", "--ids", "9b2f1e7d-1c3a-4e5b-8d6f-0a1b2c3d4e5f")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Custom: storage account public access"))
			Expect(out).To(ContainSubstring("Critical"))
		})

		It("requires --ids for get", func() {
			server := newMockServer(nil)
			defer server.Close()
			f, stdout := newTestFactory(server)

			_, err := runFCS(f, stdout, "policies", "rules", "get")
			Expect(err).To(MatchError(ContainSubstring(`required flag(s) "ids" not set`)))
		})

		It("creates a rule with default domain and logic", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPost, prefix: rulesEntitiesPath, fixture: "policy_rule_single.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "rules", "create",
				"--name", "Custom: storage account public access", "--description", "desc", "--provider", "Azure")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Created rule: Custom: storage account public access (9b2f1e7d-1c3a-4e5b-8d6f-0a1b2c3d4e5f)\n"))
			body := decodeBody(log.last().body)
			Expect(body).To(HaveKeyWithValue("name", "Custom: storage account public access"))
			Expect(body).To(HaveKeyWithValue("provider", "Azure"))
			Expect(body).To(HaveKeyWithValue("domain", "CSPM"))
			Expect(body).To(HaveKeyWithValue("logic", "true"))
		})

		It("updates only the flags that were set", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPatch, prefix: rulesEntitiesPath, fixture: "policy_rule_single.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "rules", "update",
				"--id", "9b2f1e7d-1c3a-4e5b-8d6f-0a1b2c3d4e5f", "--name", "Renamed", "--severity", "4")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(HavePrefix("Updated rule: "))
			body := decodeBody(log.last().body)
			Expect(body).To(HaveKeyWithValue("uuid", "9b2f1e7d-1c3a-4e5b-8d6f-0a1b2c3d4e5f"))
			Expect(body).To(HaveKeyWithValue("name", "Renamed"))
			Expect(body).To(HaveKeyWithValue("severity", BeNumerically("==", 4)))
			Expect(body).NotTo(HaveKey("description"))
		})

		It("deletes rules by ID", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodDelete, prefix: rulesEntitiesPath, fixture: "policy_rules_delete.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "rules", "delete", "--ids", "r-1,r-2")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Deleted 2 rule(s)\n"))
			Expect(log.last().method).To(Equal(http.MethodDelete))
			Expect(log.last().query["ids"]).To(Equal([]string{"r-1", "r-2"}))
		})
	})

	Describe("overrides", func() {
		It("gets overrides as a table", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodGet, prefix: overridesPath, fixture: "policy_overrides.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "overrides", "get", "--ids", "ovr-11111111-2222-3333-4444-555555555555")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"UUID", "RULE_ID", "TYPE", "CRN", "REGION", "REASON"},
				[]string{"ovr-11111111-2222-3333-4444-555555555555", "7c9e6679-7425-40de-944b-e07fc1f90ae7",
					"disable", "arn:aws:iam::111122223333:root", "us-east-1", "Not", "applicable"},
			)
			Expect(log.last().query["ids"]).To(Equal([]string{"ovr-11111111-2222-3333-4444-555555555555"}))
		})

		It("gets overrides as JSON", func() {
			server := newMockServer([]route{
				{method: http.MethodGet, prefix: overridesPath, fixture: "policy_overrides.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "overrides", "get", "--ids", "ovr-1", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(1))
			Expect(items[0]).To(HaveKeyWithValue("override_type", "disable"))
		})

		It("creates an override with the default target region", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPost, prefix: overridesPath, fixture: "policy_override_create.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "overrides", "create",
				"--rule-id", "7c9e6679-7425-40de-944b-e07fc1f90ae7", "--type", "disable",
				"--crn", "arn:aws:iam::111122223333:root", "--reason", "Not applicable", "--comment", "Dev account")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Created rule override: ovr-11111111-2222-3333-4444-555555555555\n"))

			body := decodeBody(log.last().body)
			overrides, ok := body["overrides"].([]any)
			Expect(ok).To(BeTrue(), log.last().body)
			Expect(overrides).To(HaveLen(1))
			Expect(overrides[0]).To(And(
				HaveKeyWithValue("rule_id", "7c9e6679-7425-40de-944b-e07fc1f90ae7"),
				HaveKeyWithValue("override_type", "disable"),
				HaveKeyWithValue("target_region", "*"),
				HaveKeyWithValue("overrides_details", "{}"),
			))
		})

		It("deletes overrides by ID", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodDelete, prefix: overridesPath, fixture: "policy_overrides.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "policies", "overrides", "delete", "--ids", "ovr-1", "--ids", "ovr-2")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Deleted 2 rule override(s)\n"))
			Expect(log.last().query["ids"]).To(Equal([]string{"ovr-1", "ovr-2"}))
		})
	})

	DescribeTable("reports API failures through HandleAPIError",
		runAPIErrorCase,
		Entry("rules list query 503", apiErrorCase{
			args:      []string{"policies", "rules", "list"},
			routes:    []route{{method: http.MethodGet, prefix: rulesQueryPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "query policy rules",
			fragment:  serverErrorMsg,
		}),
		Entry("rules list entity fetch 503", apiErrorCase{
			args: []string{"policies", "rules", "list"},
			routes: []route{
				{method: http.MethodGet, prefix: rulesQueryPath, fixture: "policy_rules_query.json"},
				{method: http.MethodGet, prefix: rulesEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable},
			},
			operation: "get policy rules",
			fragment:  serverErrorMsg,
		}),
		Entry("rules get 503", apiErrorCase{
			args:      []string{"policies", "rules", "get", "--ids", "r-1"},
			routes:    []route{{method: http.MethodGet, prefix: rulesEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "get policy rules",
			fragment:  serverErrorMsg,
		}),
		Entry("rules create 404", apiErrorCase{
			args:      []string{"policies", "rules", "create", "--name", "n", "--description", "d", "--provider", "AWS"},
			routes:    []route{{method: http.MethodPost, prefix: rulesEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "create policy rule",
			fragment:  notFoundMsg,
		}),
		Entry("rules update 404", apiErrorCase{
			args:      []string{"policies", "rules", "update", "--id", "r-1", "--name", "n"},
			routes:    []route{{method: http.MethodPatch, prefix: rulesEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "update policy rule",
			fragment:  notFoundMsg,
		}),
		Entry("rules delete 400", apiErrorCase{
			args:      []string{"policies", "rules", "delete", "--ids", "r-1"},
			routes:    []route{{method: http.MethodDelete, prefix: rulesEntitiesPath, fixture: "api_error.json", status: http.StatusBadRequest}},
			operation: "delete policy rules",
			fragment:  badRequestMsg,
		}),
		Entry("overrides get 503", apiErrorCase{
			args:      []string{"policies", "overrides", "get", "--ids", "o-1"},
			routes:    []route{{method: http.MethodGet, prefix: overridesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "get rule overrides",
			fragment:  serverErrorMsg,
		}),
		Entry("overrides create 404", apiErrorCase{
			args: []string{"policies", "overrides", "create", "--rule-id", "r", "--type", "disable",
				"--crn", "c", "--reason", "r", "--comment", "c"},
			routes:    []route{{method: http.MethodPost, prefix: overridesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "create rule override",
			fragment:  notFoundMsg,
		}),
		Entry("overrides delete 503", apiErrorCase{
			args:      []string{"policies", "overrides", "delete", "--ids", "o-1"},
			routes:    []route{{method: http.MethodDelete, prefix: overridesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "delete rule overrides",
			fragment:  serverErrorMsg,
		}),
	)
})

var _ = Describe("falcon fcs image-assessment", Label("fcs", "imageassessment"), func() {

	It("lists policies as a table", func() {
		server := newMockServer([]route{
			{method: http.MethodGet, prefix: imagePoliciesPath, fixture: "image_policies.json"},
		})
		defer server.Close()
		f, stdout := newTestFactory(server)

		out, err := runFCS(f, stdout, "image-assessment", "list")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("Production Images"))
		Expect(out).To(ContainSubstring("Block critical CVEs in prod"))
		lines := tableRows(out)
		Expect(lines).To(HaveLen(3))
		Expect(lines[0]).To(Equal([]string{"ID", "NAME", "DESCRIPTION", "ENABLED", "PRECEDENCE", "UPDATED"}))
		Expect(lines[1][0]).To(Equal("iap-00000000-0000-0000-0000-000000000001"))
		Expect(lines[1][len(lines[1])-3:]).To(Equal([]string{"true", "1", "2026-03-01T00:00:00Z"}))
		Expect(lines[2][len(lines[2])-3:]).To(Equal([]string{"false", "2", "2026-02-15T00:00:00Z"}))
	})

	It("lists policies as JSON", func() {
		server := newMockServer([]route{
			{method: http.MethodGet, prefix: imagePoliciesPath, fixture: "image_policies.json"},
		})
		defer server.Close()
		f, stdout := newTestFactory(server)

		out, err := runFCS(f, stdout, "image-assessment", "list", "--output", "json")
		Expect(err).NotTo(HaveOccurred(), out)
		items := parseJSONArray(out)
		Expect(items).To(HaveLen(2))
		Expect(items[1]).To(HaveKeyWithValue("is_enabled", false))
	})

	It("creates a policy", func() {
		server, log := newRecordingServer([]route{
			{method: http.MethodPost, prefix: imagePoliciesPath, fixture: "image_policy_single.json"},
		})
		defer server.Close()
		f, stdout := newTestFactory(server)

		out, err := runFCS(f, stdout, "image-assessment", "create", "--name", "Staging Images", "--description", "Policy for staging")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(Equal("Created image assessment policy: Staging Images (iap-00000000-0000-0000-0000-000000000003)\n"))
		body := decodeBody(log.last().body)
		Expect(body).To(HaveKeyWithValue("name", "Staging Images"))
		Expect(body).To(HaveKeyWithValue("description", "Policy for staging"))
	})

	It("updates a policy by ID", func() {
		server, log := newRecordingServer([]route{
			{method: http.MethodPatch, prefix: imagePoliciesPath, fixture: "image_policy_single.json"},
		})
		defer server.Close()
		f, stdout := newTestFactory(server)

		out, err := runFCS(f, stdout, "image-assessment", "update",
			"--id", "iap-00000000-0000-0000-0000-000000000003", "--name", "Staging Images", "--enabled=false")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(Equal("Updated image assessment policy: Staging Images (iap-00000000-0000-0000-0000-000000000003)\n"))
		req := log.last()
		Expect(req.query.Get("id")).To(Equal("iap-00000000-0000-0000-0000-000000000003"))
		body := decodeBody(req.body)
		Expect(body).To(HaveKeyWithValue("name", "Staging Images"))
		Expect(body).To(HaveKeyWithValue("is_enabled", false))
	})

	It("deletes a policy by ID", func() {
		server, log := newRecordingServer([]route{
			{method: http.MethodDelete, prefix: imagePoliciesPath, fixture: "image_policy_delete.json"},
		})
		defer server.Close()
		f, stdout := newTestFactory(server)

		out, err := runFCS(f, stdout, "image-assessment", "delete", "--id", "iap-00000000-0000-0000-0000-000000000003")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(Equal("Deleted image assessment policy: iap-00000000-0000-0000-0000-000000000003\n"))
		Expect(log.last().query.Get("id")).To(Equal("iap-00000000-0000-0000-0000-000000000003"))
	})

	DescribeTable("reports API failures through HandleAPIError",
		runAPIErrorCase,
		Entry("list 503", apiErrorCase{
			args:      []string{"image-assessment", "list"},
			routes:    []route{{method: http.MethodGet, prefix: imagePoliciesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "list image assessment policies",
			fragment:  serverErrorMsg,
		}),
		Entry("create 400", apiErrorCase{
			args:      []string{"image-assessment", "create", "--name", "n"},
			routes:    []route{{method: http.MethodPost, prefix: imagePoliciesPath, fixture: "api_error.json", status: http.StatusBadRequest}},
			operation: "create image assessment policy",
			fragment:  badRequestMsg,
		}),
		Entry("update 404", apiErrorCase{
			args:      []string{"image-assessment", "update", "--id", "p-1"},
			routes:    []route{{method: http.MethodPatch, prefix: imagePoliciesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "update image assessment policy",
			fragment:  notFoundMsg,
		}),
		Entry("delete 404", apiErrorCase{
			args:      []string{"image-assessment", "delete", "--id", "p-1"},
			routes:    []route{{method: http.MethodDelete, prefix: imagePoliciesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "delete image assessment policy",
			fragment:  notFoundMsg,
		}),
	)
})
