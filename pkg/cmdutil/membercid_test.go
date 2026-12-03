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

package cmdutil

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/client/mssp"
	"github.com/go-openapi/runtime"
	"golang.org/x/oauth2"
)

const testMemberCID = "0123456789abcdef0123456789abcdef"

// fakeTransport returns a fixed error from Submit.
type fakeTransport struct{ err error }

func (f fakeTransport) Submit(*runtime.ClientOperation) (any, error) { return nil, f.err }

// tokenError builds the error net/http returns when the OAuth2 token request
// is refused with the given status.
func tokenError(status int) error {
	return &url.Error{
		Op:  "Get",
		URL: "https://api.crowdstrike.com/mssp/queries/children/v1",
		Err: &oauth2.RetrieveError{Response: &http.Response{StatusCode: status}},
	}
}

func TestMemberCIDTransport(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		err    error
		tagged bool
	}{
		{name: "success", err: nil, tagged: false},
		{name: "api 401", err: runtime.NewAPIError("op", nil, 401), tagged: true},
		{name: "api 403", err: runtime.NewAPIError("op", nil, 403), tagged: true},
		{name: "typed 403", err: mssp.NewQueryChildrenForbidden(), tagged: true},
		{name: "typed 401", err: mssp.NewQueryChildrenUnauthorized(), tagged: true},
		{name: "token 403", err: tokenError(403), tagged: true},
		{name: "token 401", err: tokenError(401), tagged: true},
		{name: "token 400", err: tokenError(400), tagged: false},
		{name: "api 404", err: runtime.NewAPIError("op", nil, 404), tagged: false},
		{name: "typed 429", err: mssp.NewQueryChildrenTooManyRequests(), tagged: false},
		{name: "network", err: errors.New("connection refused"), tagged: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tr := NewMemberCIDTransport(fakeTransport{err: tt.err}, testMemberCID)
			_, err := tr.Submit(&runtime.ClientOperation{})

			if !errors.Is(err, tt.err) {
				t.Fatalf("Submit error %v does not wrap original %v", err, tt.err)
			}
			var mcErr *MemberCIDError
			if got := errors.As(err, &mcErr); got != tt.tagged {
				t.Fatalf("tagged = %v, want %v (err %v)", got, tt.tagged, err)
			}
			if tt.tagged && mcErr.MemberCID != testMemberCID {
				t.Errorf("MemberCID = %q, want %q", mcErr.MemberCID, testMemberCID)
			}
		})
	}
}

func TestHandleAPIError_MemberCIDHint(t *testing.T) {
	t.Parallel()

	tag := func(err error) error { return &MemberCIDError{MemberCID: testMemberCID, Err: err} }

	tests := []struct {
		name      string
		err       error
		operation string
		want      []string
		notWant   []string
	}{
		{
			name:      "403 with member CID",
			err:       tag(runtime.NewAPIError("op", nil, 403)),
			operation: "query IOM findings",
			want:      []string{"access denied (HTTP 403)", "Member CID " + testMemberCID, "falcon auth cids"},
		},
		{
			name:      "401 with member CID",
			err:       tag(runtime.NewAPIError("op", nil, 401)),
			operation: "query IOM findings",
			want:      []string{"authentication failed (HTTP 401)", "falcon auth cids"},
		},
		{
			name:      "token refusal with member CID",
			err:       tag(tokenError(403)),
			operation: "query IOM findings",
			want:      []string{"query IOM findings:", "falcon auth cids"},
		},
		{
			name:      "typed 403 with member CID keeps scope hint",
			err:       fmt.Errorf("wrapped: %w", tag(mssp.NewQueryChildrenForbidden())),
			operation: "QueryChildren",
			want:      []string{"Required scope: Flight Control: Read", "falcon auth cids"},
		},
		{
			name:      "403 without member CID",
			err:       runtime.NewAPIError("op", nil, 403),
			operation: "query IOM findings",
			want:      []string{"access denied (HTTP 403)"},
			notWant:   []string{"falcon auth cids", "Member CID"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := HandleAPIError(tt.err, tt.operation)
			if err == nil {
				t.Fatal("expected error")
			}
			msg := err.Error()
			for _, s := range tt.want {
				if !strings.Contains(msg, s) {
					t.Errorf("message missing %q:\n%s", s, msg)
				}
			}
			for _, s := range tt.notWant {
				if strings.Contains(msg, s) {
					t.Errorf("message should not contain %q:\n%s", s, msg)
				}
			}
		})
	}
}

func TestHandleAPIError_TypedStatusErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		err       error
		operation string
		want      string
	}{
		{name: "QueryChildren 403", err: mssp.NewQueryChildrenForbidden(), operation: "QueryChildren", want: "Required scope: Flight Control: Read"},
		{name: "GetChildrenV2 403", err: mssp.NewGetChildrenV2Forbidden(), operation: "GetChildrenV2", want: "Required scope: Flight Control: Read"},
		{name: "typed 401", err: mssp.NewQueryChildrenUnauthorized(), operation: "QueryChildren", want: "authentication failed (HTTP 401)"},
		{name: "typed 429", err: mssp.NewQueryChildrenTooManyRequests(), operation: "QueryChildren", want: "rate limited (HTTP 429)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := HandleAPIError(tt.err, tt.operation); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("HandleAPIError() = %v, want message containing %q", err, tt.want)
			}
		})
	}
}
