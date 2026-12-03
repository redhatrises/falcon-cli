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
	"net/http/httptest"
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// filterRecorder records the "filter" query parameter of every request whose
// path starts with prefix, and replays fixtures through a newMockServer.
type filterRecorder struct {
	mu      sync.Mutex
	prefix  string
	filters []string
}

func (fr *filterRecorder) server(routes []route) *httptest.Server {
	replay := newMockServer(routes)
	DeferCleanup(replay.Close)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, fr.prefix) {
			fr.mu.Lock()
			fr.filters = append(fr.filters, r.URL.Query().Get("filter"))
			fr.mu.Unlock()
		}
		replay.Config.Handler.ServeHTTP(w, r)
	}))
}

func (fr *filterRecorder) recorded() []string {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	return append([]string(nil), fr.filters...)
}

var _ = Describe("--where filter shorthand", Label("where"), func() {
	const iomQueryPath = "/cloud-security-evaluations/queries/ioms/v1"

	var (
		rec    *filterRecorder
		server *httptest.Server
	)

	BeforeEach(func() {
		rec = &filterRecorder{prefix: iomQueryPath}
		server = rec.server([]route{
			{method: http.MethodGet, prefix: iomQueryPath, fixture: "iom_query.json"},
			{method: http.MethodGet, prefix: "/cloud-security-evaluations/entities/ioms/v1", fixture: "iom_entities.json"},
		})
		DeferCleanup(server.Close)
	})

	It("sends the compiled FQL combined with --filter in the API query string", func() {
		f, stdout := newTestFactory(server)

		out, err := runFCS(f, stdout, "iom", "list",
			"--filter", "status:'open',status:'new'",
			"--where", "severity=high,critical",
			"-w", "cloud_provider__NOT=O'Brien",
		)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(rec.recorded()).To(ConsistOf(
			`(status:'open',status:'new')+severity:['high','critical']+cloud_provider:!'O\'Brien'`,
		))
	})

	It("rejects a malformed term before calling the API", func() {
		f, stdout := newTestFactory(server)

		_, err := runFCS(f, stdout, "iom", "list", "--where", "severity__BOGUS=high")
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring(`"severity__BOGUS=high"`))
		Expect(rec.recorded()).To(BeEmpty())
	})
})
