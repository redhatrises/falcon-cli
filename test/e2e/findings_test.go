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
	vulnerabilitiesPath = "/container-security/combined/vulnerabilities/v1"
	iacDetectionsPath   = "/iac/combined/detections/v1"
	cloudRisksPath      = "/cloud-security-risks/combined/cloud-risks/v1"
)

var _ = Describe("falcon fcs findings", Label("fcs"), func() {

	Describe("vulnerabilities list", Label("vulnerabilities"), func() {
		routes := []route{{method: http.MethodGet, prefix: vulnerabilitiesPath, fixture: "vulnerabilities.json"}}

		It("renders vulnerabilities as a table", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "vulnerabilities", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"CVE_ID", "SEVERITY", "CVSS", "IMAGES_IMPACTED", "CONTAINERS_IMPACTED", "REMEDIATION"},
				[]string{"CVE-2024-3094", "CRITICAL", "10.0", "4", "9", "true"},
				[]string{"CVE-2023-44487", "HIGH", "7.5", "2", "0", "false"},
			)
		})

		It("sorts numerically by CVSS ascending", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "vulnerabilities", "list", "--sort-by", "cvss", "--no-headers", "--columns", "cve_id")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out, []string{"CVE-2023-44487"}, []string{"CVE-2024-3094"})
		})

		It("outputs parseable JSON", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "vulnerabilities", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("cve_id", "CVE-2024-3094"))
			Expect(items[0]).To(HaveKeyWithValue("remediation_available", true))
		})

		It("sends filter and limit to the API", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "vulnerabilities", "list", "--filter", "severity:'CRITICAL'", "--limit", "3")
			Expect(err).NotTo(HaveOccurred(), out)
			q := log.last().query
			Expect(q.Get("filter")).To(Equal("severity:'CRITICAL'"))
			Expect(q.Get("limit")).To(Equal("3"))
			Expect(q.Has("offset")).To(BeFalse())
		})
	})

	Describe("iac list", Label("iac"), func() {
		routes := []route{{method: http.MethodGet, prefix: iacDetectionsPath, fixture: "iac_detections.json"}}

		It("renders IaC detections as a table", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "iac", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"DETECTION_ID", "RESOURCE_TYPE", "FILE", "LINE", "RULE_ID", "LAST_DETECTED"},
				[]string{"iac-det-0001", "aws_s3_bucket", "terraform/storage/main.tf", "42", "rule-s3-public-read", "2026-03-12"},
				[]string{"iac-det-0002", "Microsoft.Storage/storageAccounts", "bicep/diag.bicep", "7", "rule-azure-https-only", "2026-03-11"},
			)
		})

		It("greps across columns", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "iac", "list", "--grep", "terraform", "--no-headers", "--columns", "detection_id")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out, []string{"iac-det-0001"})
		})

		It("outputs parseable JSON", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "iac", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("file_name", "terraform/storage/main.tf"))
			Expect(items[0]["rule"]).To(HaveKeyWithValue("rule_uuid", "rule-s3-public-read"))
		})
	})

	Describe("risks list", Label("risks"), func() {
		routes := []route{{method: http.MethodGet, prefix: cloudRisksPath, fixture: "risks.json"}}

		It("renders risks as a table with formatted dates", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "risks", "list", "--columns", "id,severity,provider,status,created")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"ID", "SEVERITY", "PROVIDER", "STATUS", "CREATED"},
				[]string{"risk-aws-0001", "Critical", "aws", "Open", "2026-02-14"},
				[]string{"risk-gcp-0002", "Medium", "gcp", "Resolved", "2026-01-30"},
			)

			out, err = runFCS(f, stdout, "risks", "list", "--no-headers", "--columns", "title")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("EC2 instance exposed to internet with critical CVE\nService account with owner role\n"))
		})

		It("outputs parseable JSON", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "risks", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[1]).To(HaveKeyWithValue("rule_name", "Service account with owner role"))
		})

		It("sends filter, sort and pagination to the API", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "risks", "list",
				"--filter", "severity:'High'", "--sort", "severity|desc", "--limit", "50", "--offset", "5")
			Expect(err).NotTo(HaveOccurred(), out)
			q := log.last().query
			Expect(q.Get("filter")).To(Equal("severity:'High'"))
			Expect(q.Get("sort")).To(Equal("severity|desc"))
			Expect(q.Get("limit")).To(Equal("50"))
			Expect(q.Get("offset")).To(Equal("5"))
		})

		It("greps by provider", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "risks", "list", "--grep", "gcp", "--no-headers", "--columns", "id")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out, []string{"risk-gcp-0002"})
		})
	})

	DescribeTable("reports API failures through HandleAPIError",
		runAPIErrorCase,
		Entry("vulnerabilities 503", apiErrorCase{
			args:      []string{"vulnerabilities", "list"},
			routes:    []route{{method: http.MethodGet, prefix: vulnerabilitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "ReadCombinedVulnerabilities",
			fragment:  serverErrorMsg,
		}),
		Entry("iac 404", apiErrorCase{
			args:      []string{"iac", "list"},
			routes:    []route{{method: http.MethodGet, prefix: iacDetectionsPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "CombinedDetections",
			fragment:  notFoundMsg,
		}),
		Entry("risks 503", apiErrorCase{
			args:      []string{"risks", "list"},
			routes:    []route{{method: http.MethodGet, prefix: cloudRisksPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "list cloud risks",
			fragment:  serverErrorMsg,
		}),
	)
})
