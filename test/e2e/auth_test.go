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
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"

	"github.com/go-openapi/strfmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/auth"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

const (
	childQueryPath    = "/mssp/queries/children/v1"
	childEntitiesPath = "/mssp/entities/children/GET/v2"
	testMemberCID     = "1111111111111111111111111111111a"
)

// childrenServer replays the mssp fixtures and records the QueryChildren
// offsets and GetChildrenV2 IDs it receives, so specs can check paging.
type childrenServer struct {
	*httptest.Server

	forbidden bool

	mu        sync.Mutex
	offsets   []string
	filters   []string
	entityIDs []string
}

func newChildrenServer(forbidden bool) *childrenServer {
	s := &childrenServer{forbidden: forbidden}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// recorded returns copies of the QueryChildren offsets and filters and the
// GetChildrenV2 IDs received so far.
func (s *childrenServer) recorded() (offsets, filters, entityIDs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.offsets), slices.Clone(s.filters), slices.Clone(s.entityIDs)
}

func (s *childrenServer) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.forbidden {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(mustReadFixture("mssp_forbidden.json"))
		return
	}

	switch {
	case r.Method == http.MethodGet && r.URL.Path == childQueryPath:
		offset := r.URL.Query().Get("offset")
		s.mu.Lock()
		s.offsets = append(s.offsets, offset)
		s.filters = append(s.filters, r.URL.Query().Get("filter"))
		s.mu.Unlock()

		// Page 1 returns two of the three IDs; the second page starts at offset 2.
		fixture := "mssp_children_query_page1.json"
		if offset == "2" {
			fixture = "mssp_children_query_page2.json"
		}
		_, _ = w.Write(mustReadFixture(fixture))

	case r.Method == http.MethodPost && r.URL.Path == childEntitiesPath:
		var body struct {
			IDs []string `json:"ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		s.entityIDs = append(s.entityIDs, body.IDs...)
		s.mu.Unlock()
		_, _ = w.Write(mustReadFixture("mssp_children_entities.json"))

	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"message":"not found"}]}`))
	}
}

// runAuth executes an auth subcommand in-process and returns its output.
func runAuth(f *factory.Factory, stdout *bytes.Buffer, args ...string) (string, error) {
	stdout.Reset()
	cmd := auth.NewAuthCmd(f)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	return stdout.String(), err
}

// withMemberCID makes the factory behave as it does when --member-cid is set:
// FalconClient tags 401/403 failures with the member CID, while
// ParentFalconClient stays a plain parent-CID client.
func withMemberCID(f *factory.Factory, memberCID string) {
	parent := f.FalconClient
	f.ParentFalconClient = parent
	f.FalconClient = func() (*client.CrowdStrikeAPISpecification, error) {
		c, err := parent()
		if err != nil {
			return nil, err
		}
		return client.New(cmdutil.NewMemberCIDTransport(c.Transport, memberCID), strfmt.Default), nil
	}
}

var _ = Describe("falcon auth", Label("auth"), func() {

	Describe("cids", Label("cids", "mssp"), func() {
		It("pages through every child CID and lists them in a table", func() {
			server := newChildrenServer(false)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runAuth(f, stdout, "cids")
			Expect(err).NotTo(HaveOccurred(), out)

			Expect(out).To(ContainSubstring("CID"))
			Expect(out).To(ContainSubstring("NAME"))
			Expect(out).To(ContainSubstring("CHECKSUM"))
			Expect(out).To(ContainSubstring("1111111111111111111111111111111a"))
			Expect(out).To(ContainSubstring("Acme Corp"))
			Expect(out).To(ContainSubstring("Initech"))
			Expect(out).To(ContainSubstring("initech.example.com,initech.example.org"))

			offsets, _, entityIDs := server.recorded()
			Expect(offsets).To(Equal([]string{"0", "2"}))
			Expect(entityIDs).To(ConsistOf(
				"1111111111111111111111111111111a",
				"2222222222222222222222222222222b",
				"3333333333333333333333333333333c",
			))
		})

		It("outputs JSON", func() {
			server := newChildrenServer(false)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runAuth(f, stdout, "cids", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)

			var children []map[string]any
			Expect(json.Unmarshal([]byte(out), &children)).To(Succeed(), out)
			Expect(children).To(HaveLen(3))
			Expect(children[0]).To(HaveKeyWithValue("child_cid", "1111111111111111111111111111111a"))
			Expect(children[0]).To(HaveKeyWithValue("checksum", "4f"))
		})

		It("outputs JSONL", func() {
			server := newChildrenServer(false)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runAuth(f, stdout, "cids", "--output", "jsonl")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(bytes.Count([]byte(out), []byte("\n"))).To(Equal(3))
		})

		It("outputs TOON", func() {
			server := newChildrenServer(false)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runAuth(f, stdout, "cids", "--output", "toon")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Globex Inc"))
		})

		It("passes --filter to the API and greps client-side", func() {
			server := newChildrenServer(false)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runAuth(f, stdout, "cids",
				"--filter", "cid:'1111111111111111111111111111111a'", "--grep", "acme")
			Expect(err).NotTo(HaveOccurred(), out)
			_, filters, _ := server.recorded()
			Expect(filters).To(ContainElement("cid:'1111111111111111111111111111111a'"))
			Expect(out).To(ContainSubstring("Acme Corp"))
			Expect(out).NotTo(ContainSubstring("Globex Inc"))
		})

		It("rejects a bare word as invalid FQL", func() {
			server := newChildrenServer(false)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runAuth(f, stdout, "cids", "--filter", "acme")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("invalid FQL filter"))
		})

		It("names the Flight Control scope on 403", func() {
			server := newChildrenServer(true)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runAuth(f, stdout, "cids")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("Required scope: Flight Control: Read"))
		})

		It("uses the parent-CID client even when a member CID is set", func() {
			server := newChildrenServer(true)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)
			withMemberCID(f, testMemberCID)

			_, err := runAuth(f, stdout, "cids")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("Flight Control: Read"))
			Expect(err.Error()).NotTo(ContainSubstring("Member CID"))
		})
	})

	Describe("member CID hint", Label("mssp"), func() {
		forbiddenIOM := []route{
			{method: http.MethodGet, prefix: "/cloud-security-evaluations/queries/ioms/v1", fixture: "mssp_forbidden.json", status: http.StatusForbidden},
		}

		It("points at 'falcon auth cids' when a member CID is set", func() {
			server := newMockServer(forbiddenIOM)
			defer server.Close()
			f, stdout := newTestFactory(server)
			withMemberCID(f, testMemberCID)

			_, err := runFCS(f, stdout, "iom", "list")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("access denied (HTTP 403)"))
			Expect(err.Error()).To(ContainSubstring("Member CID " + testMemberCID))
			Expect(err.Error()).To(ContainSubstring("falcon auth cids"))
		})

		It("does not mention member CIDs when none is set", func() {
			server := newMockServer(forbiddenIOM)
			defer server.Close()
			f, stdout := newTestFactory(server)

			_, err := runFCS(f, stdout, "iom", "list")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("access denied (HTTP 403)"))
			Expect(err.Error()).NotTo(ContainSubstring("falcon auth cids"))
		})
	})
})
