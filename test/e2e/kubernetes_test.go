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
	clustersPath   = "/container-security/combined/clusters/v1"
	containersPath = "/container-security/combined/containers/v1"
	imagesPath     = "/container-security/combined/images/detail/v1"
	detectionsPath = "/container-security/combined/detections/v1"
)

var _ = Describe("falcon fcs kubernetes", Label("fcs", "kubernetes"), func() {

	Describe("clusters", func() {
		routes := []route{{method: http.MethodGet, prefix: clustersPath, fixture: "k8s_clusters.json"}}

		It("renders clusters as a table", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "clusters")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"ID", "NAME", "STATUS", "K8S_VERSION", "CLOUD", "REGION"},
				[]string{"a1b2c3d4e5f60718293a4b5c6d7e8f90", "prod-eks-us-east-1", "Active", "1.30.4", "aws", "us-east-1"},
				[]string{"0f9e8d7c6b5a49382716f5e4d3c2b1a0", "staging-aks-westeurope", "Inactive", "1.29.7", "azure", "westeurope"},
			)
		})

		It("outputs parseable JSON", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "clusters", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("cluster_name", "prod-eks-us-east-1"))
			Expect(items[1]).To(HaveKeyWithValue("cloud_name", "azure"))
		})

		It("sends filter, limit and offset to the API", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "clusters",
				"--filter", "cloud_name:'aws'", "--limit", "5", "--offset", "10")
			Expect(err).NotTo(HaveOccurred(), out)
			q := log.last().query
			Expect(q.Get("filter")).To(Equal("cloud_name:'aws'"))
			Expect(q.Get("limit")).To(Equal("5"))
			Expect(q.Get("offset")).To(Equal("10"))
		})

		It("applies --grep and --sort-by client-side", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "clusters", "--grep", "AZURE", "--no-headers", "--columns", "name")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out, []string{"staging-aks-westeurope"})

			out, err = runFCS(f, stdout, "kubernetes", "clusters", "--sort-by", "-k8s_version", "--no-headers", "--columns", "k8s_version")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out, []string{"1.30.4"}, []string{"1.29.7"})
		})

		It("rejects an FQL filter without an operator before calling the API", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			_, err := runFCS(f, stdout, "kubernetes", "clusters", "--filter", "cloud_name")
			Expect(err).To(MatchError(ContainSubstring("invalid FQL filter")))
			Expect(log.all()).To(BeEmpty())
		})
	})

	Describe("containers", func() {
		routes := []route{{method: http.MethodGet, prefix: containersPath, fixture: "k8s_containers.json"}}

		It("renders containers as a table and truncates long IDs", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "containers", "--columns", "id,cluster,namespace,cloud")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"ID", "CLUSTER", "NAMESPACE", "CLOUD"},
				[]string{"c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c…", "prod-eks-us-east-1", "payments", "aws"},
				[]string{"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefd…", "staging-aks-westeurope", "web", "azure"},
			)
		})

		It("shows full IDs with --no-truncate", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "containers", "--no-truncate", "--no-headers", "--columns", "id")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"},
				[]string{"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"},
			)
		})

		It("outputs parseable JSON", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "containers", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("namespace", "payments"))
			Expect(items[0]).To(HaveKeyWithValue("pod_name", "payments-api-7d9c8b6f5-abcde"))
		})
	})

	Describe("images", func() {
		routes := []route{{method: http.MethodGet, prefix: imagesPath, fixture: "k8s_images.json"}}

		It("renders images as a table", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "images", "--columns", "registry,repository,tag,created")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"REGISTRY", "REPOSITORY", "TAG", "CREATED"},
				[]string{"registry.example.com", "payments/api", "v1.4.2", "2026-02-20T09:15:00Z"},
				[]string{"docker.io", "library/nginx", "1.27-alpine", "2026-01-05T17:45:00Z"},
			)
		})

		It("outputs JSONL with one object per line", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "images", "--output", "jsonl")
			Expect(err).NotTo(HaveOccurred(), out)
			lines := tableRows(out)
			Expect(lines).To(HaveLen(2))
			Expect(lines[0][0]).To(ContainSubstring(`"repository":"payments/api"`))
		})

		It("outputs parseable JSON", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "images", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[1]).To(HaveKeyWithValue("tag", "1.27-alpine"))
		})
	})

	Describe("detections", func() {
		routes := []route{{method: http.MethodGet, prefix: detectionsPath, fixture: "k8s_detections.json"}}

		It("renders detections as a table, defaulting missing counts to 0", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "detections")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"ID", "NAME", "SEVERITY", "TYPE", "IMAGES", "CONTAINERS", "LAST_DETECTED"},
				[]string{"det-7a1b2c3d", "CryptoMinerBinary", "critical", "malware", "3", "12", "2026-03-10T04:20:00Z"},
				[]string{"det-9e8f7a6b", "RunAsRootUser", "medium", "misconfiguration", "7", "0", "2026-03-09T22:05:00Z"},
			)
		})

		It("outputs parseable JSON", func() {
			server := newMockServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "detections", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("detection_type", "malware"))
		})

		It("sends filter, sort and pagination to the API", func() {
			server, log := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "kubernetes", "detections",
				"--filter", "detection_severity:'critical'", "--sort", "last_detected|desc", "--limit", "20", "--offset", "40")
			Expect(err).NotTo(HaveOccurred(), out)
			q := log.last().query
			Expect(q.Get("filter")).To(Equal("detection_severity:'critical'"))
			Expect(q.Get("sort")).To(Equal("last_detected|desc"))
			Expect(q.Get("limit")).To(Equal("20"))
			Expect(q.Get("offset")).To(Equal("40"))
		})
	})

	DescribeTable("reports API failures through HandleAPIError",
		runAPIErrorCase,
		Entry("clusters 503", apiErrorCase{
			args:      []string{"kubernetes", "clusters"},
			routes:    []route{{method: http.MethodGet, prefix: clustersPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "ClusterCombined",
			fragment:  serverErrorMsg,
		}),
		Entry("containers 400 with an unknown filter field", apiErrorCase{
			args:      []string{"kubernetes", "containers", "--filter", "bogus:'x'"},
			routes:    []route{{method: http.MethodGet, prefix: containersPath, fixture: "api_error.json", status: http.StatusBadRequest}},
			operation: "ContainerCombined",
			fragment:  "Known filter fields: cluster_name, namespace",
		}),
		Entry("images 502", apiErrorCase{
			args:      []string{"kubernetes", "images"},
			routes:    []route{{method: http.MethodGet, prefix: imagesPath, fixture: "api_error.json", status: http.StatusBadGateway}},
			operation: "CombinedImageDetail",
			fragment:  serverErrorMsg,
		}),
		Entry("detections 404", apiErrorCase{
			args:      []string{"kubernetes", "detections"},
			routes:    []route{{method: http.MethodGet, prefix: detectionsPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "list container detections",
			fragment:  notFoundMsg,
		}),
	)
})
