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
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/policies"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
)

// recordedRequest is a request seen by a recordingServer.
type recordedRequest struct {
	method string
	path   string
	query  string
	body   []byte
}

// recordingServer replays fixtures like newMockServer and also records every
// request, so specs can assert what was (or was not) sent to the API.
type recordingServer struct {
	*httptest.Server

	mu       sync.Mutex
	requests []recordedRequest
}

func newRecordingServer(routes []route) *recordingServer {
	rs := &recordingServer{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rs.mu.Lock()
		rs.requests = append(rs.requests, recordedRequest{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: body})
		rs.mu.Unlock()

		for _, rt := range routes {
			if r.Method == rt.method && strings.HasPrefix(r.URL.Path, rt.prefix) {
				status := rt.status
				if status == 0 {
					status = http.StatusOK
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write(mustReadFixture(rt.fixture))
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"message":"not found"}]}`))
	}))
	return rs
}

// requestsTo returns the recorded requests with the given method and path.
func (rs *recordingServer) requestsTo(method, path string) []recordedRequest {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	var out []recordedRequest
	for _, r := range rs.requests {
		if r.method == method && r.path == path {
			out = append(out, r)
		}
	}
	return out
}

func (rs *recordingServer) requestCount() int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return len(rs.requests)
}

// runPolicies executes a policies subcommand in-process and returns its output.
func runPolicies(f *factory.Factory, stdout *bytes.Buffer, args ...string) (string, error) {
	stdout.Reset()
	cmd := policies.NewPoliciesCmd(f)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	return stdout.String(), err
}

// createBody is the part of a create request the specs check.
type createBody struct {
	Resources []struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		PlatformName string `json:"platform_name"`
		CloneID      string `json:"clone_id"`
		Settings     []struct {
			ID    string `json:"id"`
			Value any    `json:"value"`
		} `json:"settings"`
	} `json:"resources"`
}

func parseCreateBody(raw []byte) createBody {
	var body createBody
	Expect(json.Unmarshal(raw, &body)).To(Succeed(), string(raw))
	Expect(body.Resources).To(HaveLen(1))
	return body
}

const (
	preventionPath         = "/policy/entities/prevention/v1"
	preventionCombinedPath = "/policy/combined/prevention/v1"
	responsePath           = "/policy/entities/response/v1"
	responseCombinedPath   = "/policy/combined/response/v1"
)

var _ = Describe("falcon policies", Label("policies"), func() {
	var tmp string

	BeforeEach(func() {
		tmp = GinkgoT().TempDir()
	})

	writeFile := func(name, content string) string {
		p := filepath.Join(tmp, name)
		Expect(os.WriteFile(p, []byte(content), 0o600)).To(Succeed())
		return p
	}

	Describe("prevention", Label("prevention"), func() {
		var rs *recordingServer

		BeforeEach(func() {
			rs = newRecordingServer([]route{
				{method: http.MethodGet, prefix: preventionCombinedPath, fixture: "prevention_policies_combined.json"},
				{method: http.MethodGet, prefix: preventionPath, fixture: "prevention_policies_get.json"},
				{method: http.MethodPost, prefix: preventionPath, fixture: "prevention_policies_create.json", status: http.StatusCreated},
			})
			DeferCleanup(rs.Close)
		})

		It("lists policies as a table", func() {
			f, stdout := newTestFactory(rs.Server)
			out, err := runPolicies(f, stdout, "prevention", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("NAME"))
			Expect(out).To(ContainSubstring("Baseline"))
			Expect(out).To(ContainSubstring("Linux Default"))
			Expect(out).To(ContainSubstring("Servers"))
		})

		It("passes filter, sort and paging to the API", func() {
			f, stdout := newTestFactory(rs.Server)
			out, err := runPolicies(f, stdout, "prevention", "list",
				"--filter", "platform_name:'Windows'", "--sort", "name.asc", "--limit", "10", "--offset", "5")
			Expect(err).NotTo(HaveOccurred(), out)
			reqs := rs.requestsTo(http.MethodGet, preventionCombinedPath)
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].query).To(ContainSubstring("limit=10"))
			Expect(reqs[0].query).To(ContainSubstring("offset=5"))
			Expect(reqs[0].query).To(ContainSubstring("sort=name.asc"))
			Expect(reqs[0].query).To(ContainSubstring("filter=platform_name"))
		})

		It("lists policies as JSON with settings", func() {
			f, stdout := newTestFactory(rs.Server)
			out, err := runPolicies(f, stdout, "prevention", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring(`"prevention_settings"`))
			Expect(out).To(ContainSubstring(`"CloudAntiMalware"`))
		})

		It("greps list output client-side", func() {
			f, stdout := newTestFactory(rs.Server)
			out, err := runPolicies(f, stdout, "prevention", "list", "--grep", "linux")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Linux Default"))
			Expect(out).NotTo(ContainSubstring("Baseline"))
		})

		It("rejects an invalid FQL filter", func() {
			f, stdout := newTestFactory(rs.Server)
			_, err := runPolicies(f, stdout, "prevention", "list", "--filter", "name")
			Expect(err).To(MatchError(ContainSubstring("invalid FQL filter")))
			Expect(rs.requestCount()).To(BeZero())
		})

		It("gets policies by ID", func() {
			f, stdout := newTestFactory(rs.Server)
			out, err := runPolicies(f, stdout, "prevention", "get", "--ids", "aaaa0000000000000000000000000001")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Baseline"))
			Expect(rs.requestsTo(http.MethodGet, preventionPath)[0].query).To(ContainSubstring("ids=aaaa0000000000000000000000000001"))
		})

		It("exports a policy by ID as YAML without tenant-specific data", func() {
			f, stdout := newTestFactory(rs.Server)
			out, err := runPolicies(f, stdout, "prevention", "export", "--id", "aaaa0000000000000000000000000001")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(HavePrefix("apiVersion: falcon-cli/v1\nkind: PreventionPolicy\n"))
			Expect(out).To(ContainSubstring("platform: Windows"))
			Expect(out).To(ContainSubstring("id: CloudAntiMalware"))
			for _, leaked := range []string{"aaaa0000", "cid0000", "admin@example.com", "2026-0", "Servers", "group0000"} {
				Expect(out).NotTo(ContainSubstring(leaked))
			}
		})

		It("exports a policy by name to a JSON file", func() {
			f, stdout := newTestFactory(rs.Server)
			file := filepath.Join(tmp, "baseline.json")
			out, err := runPolicies(f, stdout, "prevention", "export", "--name", "baseline", "--file", file)
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Exported prevention policy \"Baseline\""))

			data, err := os.ReadFile(file)
			Expect(err).NotTo(HaveOccurred())
			var doc map[string]any
			Expect(json.Unmarshal(data, &doc)).To(Succeed())
			Expect(doc).To(HaveKeyWithValue("kind", "PreventionPolicy"))
		})

		It("reports a missing policy name", func() {
			f, stdout := newTestFactory(rs.Server)
			_, err := runPolicies(f, stdout, "prevention", "export", "--name", "Nope")
			Expect(err).To(MatchError(ContainSubstring(`no prevention policy named "Nope"`)))
		})

		It("requires --id or --name for export", func() {
			f, stdout := newTestFactory(rs.Server)
			_, err := runPolicies(f, stdout, "prevention", "export")
			Expect(err).To(MatchError(ContainSubstring("at least one of the flags in the group [id name] is required")))
		})

		It("round-trips export into an identical create request", func() {
			f, stdout := newTestFactory(rs.Server)
			file := filepath.Join(tmp, "baseline.yaml")
			out, err := runPolicies(f, stdout, "prevention", "export", "--id", "aaaa0000000000000000000000000001", "--file", file)
			Expect(err).NotTo(HaveOccurred(), out)

			out, err = runPolicies(f, stdout, "prevention", "import", "--file", file, "--name", "Baseline (copy)")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring(`Created prevention policy "Baseline (copy)" (Windows): bbbb0000000000000000000000000009`))

			creates := rs.requestsTo(http.MethodPost, preventionPath)
			Expect(creates).To(HaveLen(1))
			res := parseCreateBody(creates[0].body).Resources[0]
			Expect(res.Name).To(Equal("Baseline (copy)"))
			Expect(res.Description).To(Equal("Org baseline"))
			Expect(res.PlatformName).To(Equal("Windows"))
			Expect(res.CloneID).To(BeEmpty())

			got := map[string]any{}
			for _, s := range res.Settings {
				got[s.ID] = s.Value
			}
			Expect(got).To(Equal(map[string]any{
				"CloudAntiMalware":           map[string]any{"detection": "MODERATE", "prevention": "CAUTIOUS"},
				"CustomBlacklisting":         map[string]any{"enabled": true},
				"PreventSuspiciousProcesses": map[string]any{"enabled": false},
			}))
		})

		It("refuses to import over an existing policy name", func() {
			f, stdout := newTestFactory(rs.Server)
			file := writeFile("dup.yaml", `apiVersion: falcon-cli/v1
kind: PreventionPolicy
metadata:
  name: BASELINE
spec:
  platform: windows
  categories: []
`)
			_, err := runPolicies(f, stdout, "prevention", "import", "--file", file)
			Expect(err).To(MatchError(ContainSubstring(`a prevention policy named "Baseline" already exists on Windows (ID aaaa0000000000000000000000000001)`)))
			Expect(rs.requestsTo(http.MethodPost, preventionPath)).To(BeEmpty())
		})

		It("validates the file without creating anything in dry-run mode", func() {
			f, stdout := newTestFactory(rs.Server)
			file := writeFile("new.yaml", `apiVersion: falcon-cli/v1
kind: PreventionPolicy
metadata:
  name: Brand New
spec:
  platform: Mac
  categories:
    - name: Sensor Capabilities
      settings:
        - id: SensorTamperingProtection
          value: {enabled: true}
`)
			out, err := runPolicies(f, stdout, "prevention", "import", "--file", file, "--dry-run")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring(`Dry run: would create prevention policy "Brand New" (Mac) with 1 setting(s)`))
			Expect(rs.requestsTo(http.MethodPost, preventionPath)).To(BeEmpty())
		})

		It("reads the policy file from stdin", func() {
			f, stdout := newTestFactory(rs.Server)
			f.IOStreams.In = io.NopCloser(strings.NewReader(`{"apiVersion":"falcon-cli/v1","kind":"PreventionPolicy",` +
				`"metadata":{"name":"From Stdin"},"spec":{"platform":"Linux","categories":[]}}`))
			out, err := runPolicies(f, stdout, "prevention", "import", "--file", "-")
			Expect(err).NotTo(HaveOccurred(), out)
			res := parseCreateBody(rs.requestsTo(http.MethodPost, preventionPath)[0].body).Resources[0]
			Expect(res.Name).To(Equal("From Stdin"))
			Expect(res.PlatformName).To(Equal("Linux"))
		})

		DescribeTable("rejects invalid files before any API call",
			func(content, wantErr string) {
				f, stdout := newTestFactory(rs.Server)
				file := writeFile("bad.yaml", content)
				_, err := runPolicies(f, stdout, "prevention", "import", "--file", file)
				Expect(err).To(MatchError(ContainSubstring(wantErr)))
				Expect(rs.requestCount()).To(BeZero())
			},
			Entry("response policy file", "apiVersion: falcon-cli/v1\nkind: ResponsePolicy\nmetadata: {name: X}\nspec: {platform: Mac, categories: []}\n",
				"use 'falcon policies response import'"),
			Entry("missing platform", "apiVersion: falcon-cli/v1\nkind: PreventionPolicy\nmetadata: {name: X}\nspec: {categories: []}\n",
				"spec.platform"),
			Entry("wrong schema version", "apiVersion: v0\nkind: PreventionPolicy\nmetadata: {name: X}\nspec: {platform: Mac}\n",
				`apiVersion is "v0"`),
			Entry("unknown field", "apiVersion: falcon-cli/v1\nkind: PreventionPolicy\nid: abc\n",
				"field id not found"),
			Entry("not YAML", "{{{", "parse policy file"),
		)

		It("reports a missing file", func() {
			f, stdout := newTestFactory(rs.Server)
			_, err := runPolicies(f, stdout, "prevention", "import", "--file", filepath.Join(tmp, "missing.yaml"))
			Expect(err).To(MatchError(ContainSubstring("open policy file")))
		})

		It("rejects an empty --name", func() {
			f, stdout := newTestFactory(rs.Server)
			file := writeFile("ok.yaml", "apiVersion: falcon-cli/v1\nkind: PreventionPolicy\nmetadata: {name: X}\nspec: {platform: Mac, categories: []}\n")
			_, err := runPolicies(f, stdout, "prevention", "import", "--file", file, "--name", "")
			Expect(err).To(MatchError(ContainSubstring("--name must not be empty")))
			Expect(rs.requestCount()).To(BeZero())
		})
	})

	Describe("response", Label("response"), func() {
		It("exports and imports a Real Time Response policy", func() {
			rs := newRecordingServer([]route{
				{method: http.MethodGet, prefix: responseCombinedPath, fixture: "response_policies_combined.json"},
				{method: http.MethodPost, prefix: responsePath, fixture: "response_policies_create.json", status: http.StatusCreated},
			})
			DeferCleanup(rs.Close)
			f, stdout := newTestFactory(rs.Server)

			By("exporting by name to stdout")
			out, err := runPolicies(f, stdout, "response", "export", "--name", "RTR Responders", "--platform", "mac")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("kind: ResponsePolicy"))
			Expect(rs.requestsTo(http.MethodGet, responseCombinedPath)[0].query).To(ContainSubstring("platform_name"))
			file := writeFile("rtr.yaml", out)

			By("importing under a new name")
			out, err = runPolicies(f, stdout, "response", "import", "--file", file, "--name", "RTR Responders (staging)")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("dddd0000000000000000000000000009"))

			res := parseCreateBody(rs.requestsTo(http.MethodPost, responsePath)[0].body).Resources[0]
			Expect(res.PlatformName).To(Equal("Mac"))
			Expect(res.Settings).To(HaveLen(2))
			Expect(res.Settings[0].ID).To(Equal("RealTimeFunctionality"))
		})

		It("rejects a prevention file", func() {
			rs := newRecordingServer(nil)
			DeferCleanup(rs.Close)
			f, stdout := newTestFactory(rs.Server)
			file := writeFile("p.yaml", "apiVersion: falcon-cli/v1\nkind: PreventionPolicy\nmetadata: {name: X}\nspec: {platform: Mac, categories: []}\n")
			_, err := runPolicies(f, stdout, "response", "import", "--file", file)
			Expect(err).To(MatchError(ContainSubstring("use 'falcon policies prevention import'")))
			Expect(rs.requestCount()).To(BeZero())
		})

		It("names the failed operation on an API error", func() {
			rs := newRecordingServer([]route{
				{method: http.MethodGet, prefix: responseCombinedPath, fixture: "policies_forbidden.json", status: http.StatusForbidden},
			})
			DeferCleanup(rs.Close)
			f, stdout := newTestFactory(rs.Server)
			_, err := runPolicies(f, stdout, "response", "list")
			Expect(err).To(MatchError(HavePrefix("QueryCombinedRTResponsePolicies: ")))
			Expect(err).To(MatchError(ContainSubstring("Required scope: Response policies: Read")))
		})
	})
})
