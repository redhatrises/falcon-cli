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
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/rtr"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
)

const (
	pathBatchInit  = "/real-time-response/combined/batch-init-session/v1"
	pathBatchCmd   = "/real-time-response/combined/batch-command/v1"
	pathBatchAR    = "/real-time-response/combined/batch-active-responder-command/v1"
	pathBatchAdmin = "/real-time-response/combined/batch-admin-command/v1"
	pathHosts      = "/devices/combined/devices/v1"
)

// recordedRequest is one request the RTR mock server received.
type recordedRequest struct {
	Method string
	Path   string
	Query  string
	Body   map[string]any
}

// rtrServer serves fixture routes like newMockServer and records every
// request so specs can assert on the endpoint and body sent.
type rtrServer struct {
	*httptest.Server

	mu       sync.Mutex
	requests []recordedRequest
}

// newRTRServer starts a recording server. A route with an empty fixture
// blocks until the client gives up, to simulate a host that never answers.
func newRTRServer(routes []route) *rtrServer {
	s := &rtrServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		rec := recordedRequest{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &rec.Body)
		}
		s.mu.Lock()
		s.requests = append(s.requests, rec)
		s.mu.Unlock()

		for _, rt := range routes {
			if r.Method != rt.method || !strings.HasPrefix(r.URL.Path, rt.prefix) {
				continue
			}
			if rt.fixture == "" {
				<-r.Context().Done()
				return
			}
			status := rt.status
			if status == 0 {
				status = http.StatusOK
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(mustReadFixture(rt.fixture))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"message":"not found"}]}`))
	}))
	return s
}

// paths returns the request paths received so far, in order.
func (s *rtrServer) paths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.requests))
	for _, r := range s.requests {
		out = append(out, r.Path)
	}
	return out
}

// request returns the first request received for path.
func (s *rtrServer) request(path string) recordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.Path == path {
			return r
		}
	}
	Fail("no request for " + path)
	return recordedRequest{}
}

// newRTRFactory wires a factory to the server with stdout and stderr kept
// apart, so JSON output can be parsed without the confirmation notice.
func newRTRFactory(s *rtrServer) (*factory.Factory, *bytes.Buffer, *bytes.Buffer) {
	f, stdout := newTestFactory(s.Server)
	var stderr bytes.Buffer
	f.IOStreams.ErrOut = &stderr
	return f, stdout, &stderr
}

// runRTR executes an rtr subcommand in-process and returns stdout.
func runRTR(f *factory.Factory, stdout, stderr *bytes.Buffer, args ...string) (string, error) {
	stdout.Reset()
	stderr.Reset()
	cmd := rtr.NewRTRCmd(f)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	return stdout.String(), err
}

// rtrResult mirrors the JSON emitted per host by rtr run.
type rtrResult struct {
	DeviceID      string   `json:"device_id"`
	Hostname      string   `json:"hostname"`
	SessionID     string   `json:"session_id"`
	Status        string   `json:"status"`
	Complete      bool     `json:"complete"`
	OfflineQueued bool     `json:"offline_queued"`
	Stdout        string   `json:"stdout"`
	Stderr        string   `json:"stderr"`
	Errors        []string `json:"errors"`
}

var _ = Describe("falcon rtr", Label("rtr"), func() {

	batchRoutes := func(cmdPath string) []route {
		return []route{
			{method: http.MethodPost, prefix: pathBatchInit, fixture: "rtr_batch_init.json", status: http.StatusCreated},
			{method: http.MethodPost, prefix: cmdPath, fixture: "rtr_batch_cmd.json", status: http.StatusCreated},
			{method: http.MethodGet, prefix: pathHosts, fixture: "rtr_hosts_combined.json"},
		}
	}

	Describe("run", func() {
		It("runs a read-only command on one host without confirmation", func() {
			s := newRTRServer(batchRoutes(pathBatchCmd))
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			out, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--command", `ls C:\Windows\Temp`, "--timeout", "45s")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(stderr.String()).To(BeEmpty())

			Expect(s.paths()).To(Equal([]string{pathBatchInit, pathBatchCmd}))

			initReq := s.request(pathBatchInit)
			Expect(initReq.Query).To(ContainSubstring("timeout_duration=45s"))
			Expect(initReq.Body["host_ids"]).To(Equal([]any{"aid-0001"}))
			Expect(initReq.Body["queue_offline"]).To(BeFalse())

			cmdReq := s.request(pathBatchCmd)
			Expect(cmdReq.Query).To(ContainSubstring("timeout_duration=45s"))
			Expect(cmdReq.Body["batch_id"]).To(Equal("batch-0001"))
			Expect(cmdReq.Body["base_command"]).To(Equal("ls"))
			Expect(cmdReq.Body["command_string"]).To(Equal(`ls C:\Windows\Temp`))
			Expect(cmdReq.Body["optional_hosts"]).To(Equal([]any{"aid-0001"}))

			Expect(out).To(ContainSubstring("DEVICE_ID"))
			Expect(out).To(ContainSubstring("aid-0001"))
			Expect(out).To(ContainSubstring("complete"))
			// Table output is one line per host, newlines collapsed, long output truncated.
			Expect(out).To(ContainSubstring(`Directory listing for C:\Windows\Temp Name Type S…`))
			Expect(out).NotTo(ContainSubstring("file2.tmp"))
		})

		It("emits full per-host results as JSON", func() {
			s := newRTRServer(batchRoutes(pathBatchCmd))
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			out, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001,aid-0002,aid-0003",
				"--command", "ls", "--yes", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(stderr.String()).To(ContainSubstring("Matched 3 host(s)."))

			// Hosts that failed to connect are not sent the command.
			Expect(s.request(pathBatchCmd).Body["optional_hosts"]).To(Equal([]any{"aid-0001", "aid-0002"}))

			var results []rtrResult
			Expect(json.Unmarshal([]byte(out), &results)).To(Succeed(), out)
			Expect(results).To(HaveLen(3))

			Expect(results[0].DeviceID).To(Equal("aid-0001"))
			Expect(results[0].Status).To(Equal("complete"))
			Expect(results[0].SessionID).To(Equal("sess-0001"))
			Expect(results[0].Stdout).To(ContainSubstring("file1.log  .log  1024\nfile2.tmp"))

			Expect(results[1].DeviceID).To(Equal("aid-0002"))
			Expect(results[1].Status).To(Equal("incomplete"))

			Expect(results[2].DeviceID).To(Equal("aid-0003"))
			Expect(results[2].Status).To(Equal("error"))
			Expect(results[2].Errors).To(ContainElement(ContainSubstring("Could not find sensor for aid")))
		})

		It("emits one JSON object per host as JSONL", func() {
			s := newRTRServer(batchRoutes(pathBatchCmd))
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			out, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--host", "aid-0002",
				"--command", "ls", "--yes", "--output", "jsonl")
			Expect(err).NotTo(HaveOccurred(), out)
			lines := strings.Split(strings.TrimSpace(out), "\n")
			Expect(lines).To(HaveLen(2))
			var first rtrResult
			Expect(json.Unmarshal([]byte(lines[0]), &first)).To(Succeed())
			Expect(first.DeviceID).To(Equal("aid-0001"))
		})

		DescribeTable("uses the batch endpoint of the selected level",
			func(level, command, wantPath string) {
				s := newRTRServer(batchRoutes(wantPath))
				defer s.Close()
				f, stdout, stderr := newRTRFactory(s)

				out, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--level", level, "--command", command)
				Expect(err).NotTo(HaveOccurred(), out)
				Expect(s.paths()).To(Equal([]string{pathBatchInit, wantPath}))
				Expect(s.request(wantPath).Body["base_command"]).To(Equal(strings.Fields(command)[0]))
			},
			Entry("read-only", "read-only", "ps", pathBatchCmd),
			Entry("active-responder", "active-responder", "kill 1234", pathBatchAR),
			Entry("admin", "admin", "runscript -Raw=```Get-Process```", pathBatchAdmin),
			Entry("admin running a read-only command", "admin", "ls", pathBatchAdmin),
		)

		It("rejects a command above the selected level before calling the API", func() {
			s := newRTRServer(batchRoutes(pathBatchCmd))
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			_, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--command", "kill 1234")
			Expect(err).To(MatchError(ContainSubstring(`requires --level active-responder`)))
			Expect(s.paths()).To(BeEmpty())
		})

		It("rejects an unknown base command", func() {
			s := newRTRServer(nil)
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			_, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--command", "format c:")
			Expect(err).To(MatchError(ContainSubstring("unknown RTR command")))
			Expect(s.paths()).To(BeEmpty())
		})

		It("requires --host or --filter, but not both", func() {
			s := newRTRServer(nil)
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			_, err := runRTR(f, stdout, stderr, "run", "--command", "ls")
			Expect(err).To(MatchError(ContainSubstring("host filter")))

			_, err = runRTR(f, stdout, stderr, "run", "--command", "ls", "--host", "a", "--filter", "hostname:'x'")
			Expect(err).To(MatchError(ContainSubstring("none of the others can be")))
		})

		It("requires confirmation for several hosts when it cannot prompt", func() {
			s := newRTRServer(batchRoutes(pathBatchCmd))
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			_, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001,aid-0002", "--command", "ls")
			Expect(err).To(MatchError(ContainSubstring("re-run with --yes")))
			Expect(stderr.String()).To(ContainSubstring("Matched 2 host(s)."))
			Expect(s.paths()).To(BeEmpty())
		})

		It("resolves hosts from an FQL filter and requires confirmation", func() {
			s := newRTRServer(batchRoutes(pathBatchCmd))
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			By("refusing to run without --yes")
			_, err := runRTR(f, stdout, stderr, "run", "--filter", "hostname:'web*'", "--command", "ls")
			Expect(err).To(MatchError(ContainSubstring("re-run with --yes")))
			Expect(stderr.String()).To(ContainSubstring("Matched 2 host(s)."))
			Expect(s.paths()).To(Equal([]string{pathHosts}))

			By("running with --yes")
			out, err := runRTR(f, stdout, stderr, "run", "--filter", "hostname:'web*'", "--command", "ls", "--yes")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(s.request(pathHosts).Query).To(ContainSubstring("filter=hostname"))
			Expect(s.request(pathBatchInit).Body["host_ids"]).To(Equal([]any{"aid-0001", "aid-0002"}))
			// Hostnames come from the hosts API at no extra cost.
			Expect(out).To(ContainSubstring("web-win-01"))
			Expect(out).To(ContainSubstring("web-lnx-02"))
		})

		It("rejects a malformed FQL filter", func() {
			s := newRTRServer(nil)
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			_, err := runRTR(f, stdout, stderr, "run", "--filter", "hostname", "--command", "ls")
			Expect(err).To(MatchError(ContainSubstring("invalid FQL filter")))
		})

		It("queues for offline hosts when asked", func() {
			s := newRTRServer(batchRoutes(pathBatchCmd))
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			out, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--command", "ls", "--queue-offline")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(s.request(pathBatchInit).Body["queue_offline"]).To(BeTrue())
			Expect(s.request(pathBatchCmd).Body["persist_all"]).To(BeTrue())
		})

		It("names the missing scope on HTTP 403", func() {
			s := newRTRServer([]route{
				{method: http.MethodPost, prefix: pathBatchInit, fixture: "rtr_batch_init.json", status: http.StatusCreated},
				{method: http.MethodPost, prefix: pathBatchAdmin, fixture: "rtr_forbidden.json", status: http.StatusForbidden},
			})
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			_, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--level", "admin", "--command", "put tool.exe")
			Expect(err).To(MatchError(ContainSubstring("Required scope: Real Time Response (Admin): Write")))
		})

		It("fails when the command fails on every host", func() {
			s := newRTRServer(batchRoutes(pathBatchCmd))
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			out, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0003", "--command", "ls")
			Expect(err).To(MatchError(ContainSubstring("failed on all 1 host(s)")))
			// The per-host result is still printed.
			Expect(out).To(ContainSubstring("Could not find sensor for aid"))
			// No host connected, so no command was sent.
			Expect(s.paths()).To(Equal([]string{pathBatchInit}))
		})

		It("gives up when the API does not answer within the timeout", func() {
			s := newRTRServer([]route{
				{method: http.MethodPost, prefix: pathBatchInit, fixture: ""},
			})
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			_, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--command", "ls", "--timeout", "1s")
			Expect(err).To(MatchError(ContainSubstring("no response from the Falcon API")))
		})

		It("rejects a timeout above the RTR maximum", func() {
			s := newRTRServer(nil)
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			_, err := runRTR(f, stdout, stderr, "run", "--host", "aid-0001", "--command", "ls", "--timeout", "10m")
			Expect(err).To(MatchError(ContainSubstring("invalid --timeout")))
		})
	})

	Describe("sessions list", func() {
		It("lists sessions", func() {
			s := newRTRServer([]route{
				{method: http.MethodGet, prefix: "/real-time-response/queries/sessions/v1", fixture: "rtr_sessions_query.json"},
				{method: http.MethodPost, prefix: "/real-time-response/entities/sessions/GET/v1", fixture: "rtr_sessions_entities.json"},
			})
			defer s.Close()
			f, stdout, stderr := newRTRFactory(s)

			out, err := runRTR(f, stdout, stderr, "sessions", "list", "--filter", "deleted_at:null")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("sess-0001"))
			Expect(out).To(ContainSubstring("web-win-01"))
			Expect(out).To(ContainSubstring("2026-11-30"))
			Expect(s.request("/real-time-response/entities/sessions/GET/v1").Body["ids"]).To(Equal([]any{"sess-0001"}))
		})
	})
})
