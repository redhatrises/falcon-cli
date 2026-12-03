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

// Package e2e_test exercises fcs commands end-to-end using in-process cobra
// execution against an httptest.Server that replays fixture JSON. No network
// calls, no credentials, no pre-built binary required.
package e2e_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	openapi "github.com/go-openapi/runtime"
	httptransport "github.com/go-openapi/runtime/client"
	"github.com/go-openapi/strfmt"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/fcs"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "falcon fcs e2e")
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// testdataPath resolves a fixture file under testdata/.
func testdataPath(name string) string {
	return filepath.Join("testdata", name)
}

// mustReadFixture reads a testdata file or fails the test.
func mustReadFixture(name string) []byte {
	data, err := os.ReadFile(testdataPath(name))
	Expect(err).NotTo(HaveOccurred(), "fixture %s", name)
	return data
}

// route is a single endpoint mapping for the mock server.
type route struct {
	method  string
	prefix  string
	fixture string
	status  int
}

// newMockServer creates an httptest.Server backed by a list of routes.
// Routes are matched by method + path prefix (first match wins).
func newMockServer(routes []route) *httptest.Server {
	mux := http.NewServeMux()
	mux.Handle("/", mockHandler(routes))
	return httptest.NewServer(mux)
}

// mockHandler replays the fixture of the first route matching the request
// method and path prefix, and returns 404 when no route matches.
func mockHandler(routes []route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, rt := range routes {
			if r.Method == rt.method && strings.HasPrefix(r.URL.Path, rt.prefix) {
				status := rt.status
				if status == 0 {
					status = http.StatusOK
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				data := mustReadFixture(rt.fixture)
				_, _ = w.Write(data)
				return
			}
		}
		// No match — return 404
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"message":"not found"}]}`))
	})
}

// recordedRequest is a request captured by a recording mock server.
type recordedRequest struct {
	method string
	path   string
	query  url.Values
	body   string
}

// recordedLog collects requests received by a recording mock server.
type recordedLog struct {
	mu   sync.Mutex
	reqs []recordedRequest
}

// all returns a copy of the recorded requests.
func (l *recordedLog) all() []recordedRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]recordedRequest(nil), l.reqs...)
}

// last returns the most recently recorded request.
func (l *recordedLog) last() recordedRequest {
	reqs := l.all()
	Expect(reqs).NotTo(BeEmpty(), "no requests recorded")
	return reqs[len(reqs)-1]
}

// newRecordingServer behaves like newMockServer and also records every
// request so specs can assert on the query string and body that were sent.
func newRecordingServer(routes []route) (*httptest.Server, *recordedLog) {
	log := &recordedLog{}
	inner := mockHandler(routes)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		log.mu.Lock()
		log.reqs = append(log.reqs, recordedRequest{
			method: r.Method,
			path:   r.URL.Path,
			query:  r.URL.Query(),
			body:   string(body),
		})
		log.mu.Unlock()
		inner.ServeHTTP(w, r)
	}))
	return server, log
}

// expectAPIError asserts that err is the HandleAPIError message for the given
// operation and that the raw gofalcon error text was not leaked to the user.
func expectAPIError(err error, operation string, fragments ...string) {
	GinkgoHelper()
	Expect(err).To(HaveOccurred())
	msg := err.Error()
	Expect(msg).To(HavePrefix(operation + ": "))
	for _, frag := range fragments {
		Expect(msg).To(ContainSubstring(frag))
	}
	Expect(msg).NotTo(HavePrefix(operation+": ["), "raw gofalcon error was passed through")
}

// parseJSONArray decodes --output json and fails the spec if it is not an
// array of objects.
func parseJSONArray(out string) []map[string]any {
	GinkgoHelper()
	var items []map[string]any
	Expect(json.Unmarshal([]byte(out), &items)).To(Succeed(), out)
	return items
}

// tableRows splits table output into rows of whitespace-separated cells,
// dropping blank lines. Cell values in fixtures never contain spaces when a
// spec relies on cell positions.
func tableRows(out string) [][]string {
	var rows [][]string
	for line := range strings.SplitSeq(out, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			rows = append(rows, fields)
		}
	}
	return rows
}

// expectRows asserts that table output consists of exactly the given rows,
// header first.
func expectRows(out string, rows ...[]string) {
	GinkgoHelper()
	Expect(tableRows(out)).To(Equal(rows), out)
}

// apiErrorCase is one command run against an endpoint that fails.
type apiErrorCase struct {
	args      []string
	routes    []route
	operation string
	fragment  string
}

// runAPIErrorCase runs the command and asserts that the failure is reported
// through HandleAPIError for the expected operation.
func runAPIErrorCase(c apiErrorCase) {
	server := newMockServer(c.routes)
	defer server.Close()
	f, stdout := newTestFactory(server)

	_, err := runFCS(f, stdout, c.args...)
	expectAPIError(err, c.operation, c.fragment)
}

const (
	serverErrorMsg = "Falcon API server error"
	notFoundMsg    = "resource not found (HTTP 404)"
	featureMsg     = "feature not available (HTTP 404)"
	badRequestMsg  = "bad request (HTTP 400)"
)

// newTestFactory creates a Factory wired to the given httptest.Server.
// Returns the factory and the stdout buffer for assertion.
func newTestFactory(server *httptest.Server) (*factory.Factory, *bytes.Buffer) {
	var stdout bytes.Buffer

	// Build a go-openapi transport pointing at the test server
	u := server.URL
	host := strings.TrimPrefix(u, "http://")
	transport := httptransport.New(host, "/", []string{"http"})
	transport.Transport = server.Client().Transport
	// Ensure JSON consumer is used for all responses
	transport.Consumers["application/json"] = openapi.JSONConsumer()
	transport.Producers["application/json"] = openapi.JSONProducer()

	falconClient := client.New(transport, strfmt.Default)

	f := &factory.Factory{
		IOStreams: &iostreams.IOStreams{
			In:     io.NopCloser(strings.NewReader("")),
			Out:    &stdout,
			ErrOut: &stdout,
		},
		Config: func() (config.Config, error) {
			return config.Config{
				ClientID:     "test-client-id-1234",
				ClientSecret: "test-secret",
			}, nil
		},
		FalconClient: func() (*client.CrowdStrikeAPISpecification, error) {
			return falconClient, nil
		},
	}

	return f, &stdout
}

// runFCS executes an fcs subcommand in-process and returns the combined output.
func runFCS(f *factory.Factory, stdout *bytes.Buffer, args ...string) (string, error) {
	stdout.Reset()
	cmd := fcs.NewFCSCmd(f)
	cmd.SetArgs(args)
	// Silence usage/error printing so we only get our output
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	return stdout.String(), err
}
