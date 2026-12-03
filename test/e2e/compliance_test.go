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
	"net/http"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	controlsQueryPath    = "/cloud-policies/queries/compliance/controls/v1"
	controlsEntitiesPath = "/cloud-policies/entities/compliance/controls/v1"
	rulePosturePath      = "/cloud-security-compliance/entities/rule-posture-summaries/v1"
)

var _ = Describe("falcon fcs compliance", Label("fcs", "compliance"), func() {

	Describe("controls", func() {
		routes := []route{
			{method: http.MethodGet, prefix: controlsQueryPath, fixture: "compliance_controls_query.json"},
			{method: http.MethodGet, prefix: controlsEntitiesPath, fixture: "compliance_controls.json"},
		}

		It("lists controls as a table", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "controls", "list", "--columns", "code,authority,requirement,origin")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"CODE", "AUTHORITY", "REQUIREMENT", "ORIGIN"},
				[]string{"CIS-1.4", "CIS", "1.4", "Default"},
				[]string{"ACME-DP-01", "ACME", "DP-01", "Custom"},
			)
		})

		It("lists controls as JSON and passes the query IDs to the entity lookup", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "controls", "list",
				"--output", "json", "--filter", "compliance_control_authority:'CIS'", "--limit", "10")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("name", "Ensure no root account access key exists"))

			reqs := log.all()
			Expect(reqs).To(HaveLen(2))
			Expect(reqs[0].query.Get("filter")).To(Equal("compliance_control_authority:'CIS'"))
			Expect(reqs[0].query.Get("limit")).To(Equal("10"))
			Expect(reqs[1].query["ids"]).To(ConsistOf("ctl-0001", "ctl-0002"))
		})

		It("prints an empty table when the query returns no IDs", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodGet, prefix: controlsQueryPath, fixture: "meta_only.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "controls", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out, []string{"CODE", "NAME", "AUTHORITY", "SECTION", "REQUIREMENT", "ORIGIN"})
			Expect(log.all()).To(HaveLen(1))
		})

		It("gets controls by ID", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "controls", "get", "--ids", "ctl-0001,ctl-0002", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(parseJSONArray(out)).To(HaveLen(2))
			Expect(log.last().query["ids"]).To(Equal([]string{"ctl-0001", "ctl-0002"}))
		})

		It("creates a control", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPost, prefix: controlsEntitiesPath, fixture: "compliance_control_create.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "controls", "create",
				"--name", "Encryption in transit", "--framework-id", "fw-acme-0001", "--section-name", "Data Protection")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Created compliance control: Encryption in transit (ACME-DP-02)\n"))
			body := decodeBody(log.last().body)
			Expect(body).To(HaveKeyWithValue("name", "Encryption in transit"))
			Expect(body).To(HaveKeyWithValue("framework_id", "fw-acme-0001"))
			Expect(body).To(HaveKeyWithValue("section_name", "Data Protection"))
		})

		It("deletes controls", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodDelete, prefix: controlsEntitiesPath, fixture: "compliance_controls_delete.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "controls", "delete", "--ids", "ctl-0002")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Deleted 1 compliance control(s)\n"))
			Expect(log.last().query["ids"]).To(Equal([]string{"ctl-0002"}))
		})
	})

	Describe("rules", func() {
		routes := []route{
			{method: http.MethodGet, prefix: controlsQueryPath, fixture: "compliance_controls_query.json"},
			{method: http.MethodGet, prefix: rulePosturePath, fixture: "compliance_rule_posture.json"},
		}

		It("renders rule posture summaries discovered from the controls query", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "rules", "--columns", "rule_id,provider,pass,fail,score")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"RULE_ID", "PROVIDER", "PASS", "FAIL", "SCORE"},
				[]string{"ctl-0001", "aws", "18", "2", "90"},
				[]string{"ctl-0002", "azure", "5", "15", "25"},
			)
			reqs := log.all()
			Expect(reqs).To(HaveLen(2))
			Expect(reqs[0].query.Get("limit")).To(Equal("100"))
			Expect(reqs[1].query["ids"]).To(Equal([]string{"ctl-0001,ctl-0002"}))
		})

		It("uses --ids directly without discovery", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "rules", "--ids", "ctl-0001", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]["posture"]).To(HaveKeyWithValue("score", BeNumerically("==", 90)))
			reqs := log.all()
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].path).To(Equal(rulePosturePath))
		})

		It("prints an empty JSON array when no rules are discovered", func() {
			server := newMockServer([]route{
				{method: http.MethodGet, prefix: controlsQueryPath, fixture: "meta_only.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "compliance", "rules", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("[]\n"))
		})
	})

	DescribeTable("reports API failures through HandleAPIError",
		runAPIErrorCase,
		Entry("controls list 404 maps to the compliance feature hint", apiErrorCase{
			args:      []string{"compliance", "controls", "list"},
			routes:    []route{{method: http.MethodGet, prefix: controlsQueryPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "query compliance controls",
			fragment:  "CSPM Compliance posture feature",
		}),
		Entry("controls list entity fetch 503", apiErrorCase{
			args: []string{"compliance", "controls", "list"},
			routes: []route{
				{method: http.MethodGet, prefix: controlsQueryPath, fixture: "compliance_controls_query.json"},
				{method: http.MethodGet, prefix: controlsEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable},
			},
			operation: "get compliance controls",
			fragment:  serverErrorMsg,
		}),
		Entry("controls get 503", apiErrorCase{
			args:      []string{"compliance", "controls", "get", "--ids", "ctl-0001"},
			routes:    []route{{method: http.MethodGet, prefix: controlsEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "get compliance controls",
			fragment:  serverErrorMsg,
		}),
		Entry("controls create 404", apiErrorCase{
			args:      []string{"compliance", "controls", "create", "--name", "n", "--framework-id", "f", "--section-name", "s"},
			routes:    []route{{method: http.MethodPost, prefix: controlsEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "create compliance control",
			fragment:  notFoundMsg,
		}),
		Entry("controls delete 503", apiErrorCase{
			args:      []string{"compliance", "controls", "delete", "--ids", "ctl-0001"},
			routes:    []route{{method: http.MethodDelete, prefix: controlsEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "delete compliance controls",
			fragment:  serverErrorMsg,
		}),
		Entry("rules posture 404 maps to the compliance feature hint", apiErrorCase{
			args:      []string{"compliance", "rules", "--ids", "ctl-0001"},
			routes:    []route{{method: http.MethodGet, prefix: rulePosturePath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "get compliance rule posture summaries",
			fragment:  "CSPM Compliance posture feature",
		}),
	)
})
