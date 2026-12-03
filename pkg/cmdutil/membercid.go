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

	"github.com/go-openapi/runtime"
	"golang.org/x/oauth2"
)

// MemberCIDError marks an authentication or authorization failure (HTTP 401
// or 403) that happened while a Flight Control member CID was set. A wrong
// member CID is the usual cause, so HandleAPIError adds a hint pointing at
// 'falcon auth cids'. Error and Unwrap pass through to the original error.
type MemberCIDError struct {
	MemberCID string
	Err       error
}

func (e *MemberCIDError) Error() string { return e.Err.Error() }

func (e *MemberCIDError) Unwrap() error { return e.Err }

// memberCIDTransport tags 401/403 failures with the member CID in use.
type memberCIDTransport struct {
	next      runtime.ClientTransport
	memberCID string
}

// NewMemberCIDTransport wraps next so that 401 and 403 failures, from either
// an API call or the OAuth2 token request, are returned as *MemberCIDError.
// It inspects responses only; it sends no extra requests.
func NewMemberCIDTransport(next runtime.ClientTransport, memberCID string) runtime.ClientTransport {
	return &memberCIDTransport{next: next, memberCID: memberCID}
}

func (t *memberCIDTransport) Submit(op *runtime.ClientOperation) (any, error) {
	res, err := t.next.Submit(op)
	if err != nil && authRejected(err) {
		return res, &MemberCIDError{MemberCID: t.memberCID, Err: err}
	}
	return res, err
}

// authRejected reports whether err is an HTTP 401 or 403 from the API, or the
// token endpoint refusing the credentials (which is how an unknown member CID
// surfaces, since the member CID is sent with the token request).
func authRejected(err error) bool {
	if code, ok := StatusCode(err); ok {
		return code == http.StatusUnauthorized || code == http.StatusForbidden
	}
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.Response != nil {
		return re.Response.StatusCode == http.StatusUnauthorized || re.Response.StatusCode == http.StatusForbidden
	}
	return false
}

// withMemberCIDHint appends a 'falcon auth cids' hint to handled when the
// original error is a *MemberCIDError.
func withMemberCIDHint(orig, handled error) error {
	var mcErr *MemberCIDError
	if !errors.As(orig, &mcErr) {
		return handled
	}
	return fmt.Errorf("%w\n\n"+
		"  Member CID %s is set (--member-cid, FALCON_MEMBER_CID, or member_cid in the config file).\n"+
		"  If it is wrong, or this API client cannot access it, requests are rejected.\n"+
		"  Run 'falcon auth cids' to list the child CIDs this API client can access",
		handled, mcErr.MemberCID)
}
