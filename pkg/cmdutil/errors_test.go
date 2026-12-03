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
	"strings"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_detections"
	"github.com/go-openapi/runtime"
)

const iomQueries = "CspmEvaluationsIomQueries"

func TestStatusCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		err      error
		wantCode int
		wantOK   bool
	}{
		{"runtime.APIError", runtime.NewAPIError("op", nil, 418), 418, true},
		{"typed 403", cloud_security_detections.NewCspmEvaluationsIomQueriesForbidden(), 403, true},
		{"wrapped typed 429", fmt.Errorf("ctx: %w", cloud_security_detections.NewCspmEvaluationsIomQueriesTooManyRequests()), 429, true},
		{"plain error", errors.New("dial tcp: connection refused"), 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, ok := StatusCode(tt.err)
			if code != tt.wantCode || ok != tt.wantOK {
				t.Errorf("StatusCode() = (%d, %v), want (%d, %v)", code, ok, tt.wantCode, tt.wantOK)
			}
		})
	}
}

func TestHandleAPIError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want string
	}{
		{"generic 403 names scope", runtime.NewAPIError("op", nil, 403), "Required scope: CSPM Assessment: Read"},
		{"typed 403 names scope", cloud_security_detections.NewCspmEvaluationsIomQueriesForbidden(), "Required scope: CSPM Assessment: Read"},
		{"typed 401", cloud_security_detections.NewCspmEvaluationsIomQueriesUnauthorized(), "authentication failed (HTTP 401)"},
		{"typed 429", cloud_security_detections.NewCspmEvaluationsIomQueriesTooManyRequests(), "rate limited (HTTP 429)"},
		{"typed 500", cloud_security_detections.NewCspmEvaluationsIomQueriesInternalServerError(), "Falcon API server error"},
		{"plain error keeps operation", errors.New("boom"), iomQueries + ": boom"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := HandleAPIError(tt.err, iomQueries)
			if got == nil || !strings.Contains(got.Error(), tt.want) {
				t.Errorf("HandleAPIError() = %v, want it to contain %q", got, tt.want)
			}
		})
	}
}

func TestHandleAPIError_Nil(t *testing.T) {
	t.Parallel()
	if err := HandleAPIError(nil, iomQueries); err != nil {
		t.Errorf("HandleAPIError(nil) = %v, want nil", err)
	}
}

func TestHandleAPIError_KeepsChainForPlainErrors(t *testing.T) {
	t.Parallel()
	base := errors.New("boom")
	if got := HandleAPIError(base, iomQueries); !errors.Is(got, base) {
		t.Errorf("HandleAPIError() = %v, want it to wrap %v", got, base)
	}
}

func apiErr(code int, payload any) error {
	return runtime.NewAPIError("[GET /some/path] SomeOperation", payload, code)
}

func TestHandleAPIErrorStatusMessages(t *testing.T) {
	t.Parallel()

	plain := errors.New("dial tcp: connection refused")

	tests := []struct {
		name      string
		err       error
		operation string
		want      []string
		notWant   []string
		wantIs    error
	}{
		{
			name:      "non API error is wrapped with operation",
			err:       plain,
			operation: "list things",
			want:      []string{"list things: dial tcp: connection refused"},
			wantIs:    plain,
		},
		{
			name:      "401 explains credentials",
			err:       apiErr(401, nil),
			operation: "list things",
			want: []string{
				"list things: authentication failed (HTTP 401)",
				"FALCON_CLIENT_ID and FALCON_CLIENT_SECRET",
				"FALCON_BASE_URL",
			},
		},
		{
			name:      "403 with known scope names the scope",
			err:       apiErr(403, nil),
			operation: "CombinedDetections",
			want: []string{
				"CombinedDetections: access denied (HTTP 403)",
				"Required scope: IaC Security: Read",
				"Enable: IaC Security: Read",
			},
			notWant: []string{"Cloud Workload Protection"},
		},
		{
			name:      "403 on a CWPP operation adds the provisioning note",
			err:       apiErr(403, nil),
			operation: "ClusterCombined",
			want: []string{
				"Required scope: Falcon Container Image: Read",
				"Falcon Cloud Workload Protection (CWPP)",
			},
		},
		{
			name:      "403 with unknown scope is generic",
			err:       apiErr(403, nil),
			operation: "list things",
			want: []string{
				"list things: access denied (HTTP 403)",
				"missing a required scope",
			},
			notWant: []string{"Required scope:"},
		},
		{
			name:      "404 on a feature-gated operation names the feature",
			err:       apiErr(404, nil),
			operation: "query compliance frameworks",
			want: []string{
				"query compliance frameworks: feature not available (HTTP 404)",
				"Requires: CSPM Compliance posture feature",
			},
		},
		{
			name:      "404 otherwise is resource not found",
			err:       apiErr(404, nil),
			operation: "get things",
			want:      []string{"get things: resource not found (HTTP 404)"},
		},
		{
			name:      "400 with filter hints and empty payload lists fields",
			err:       apiErr(400, struct{}{}),
			operation: "ContainerCombined",
			want: []string{
				"ContainerCombined: invalid filter expression",
				"Known filter fields: cluster_name, namespace",
			},
		},
		{
			name:      "400 with filter hints but informative payload is a bad request",
			err:       apiErr(400, map[string]string{"message": "limit too large"}),
			operation: "ContainerCombined",
			want:      []string{"ContainerCombined: bad request (HTTP 400) — [GET /some/path] SomeOperation (status 400)"},
			notWant:   []string{"Known filter fields"},
		},
		{
			name:      "400 without hints is a bad request with the first line",
			err:       apiErr(400, nil),
			operation: "list things",
			want:      []string{"list things: bad request (HTTP 400) — [GET /some/path] SomeOperation (status 400): null"},
		},
		{
			name:      "429 is rate limited",
			err:       apiErr(429, nil),
			operation: "list things",
			want:      []string{"list things: rate limited (HTTP 429)"},
		},
		{
			name:      "500 is a server error",
			err:       apiErr(500, nil),
			operation: "list things",
			want:      []string{"list things: Falcon API server error", "status.crowdstrike.com"},
		},
		{
			name:      "503 is a server error",
			err:       apiErr(503, nil),
			operation: "list things",
			want:      []string{"list things: Falcon API server error"},
		},
		{
			name:      "unmapped status is wrapped",
			err:       apiErr(409, nil),
			operation: "create thing",
			want:      []string{"create thing: [GET /some/path] SomeOperation (status 409)"},
		},
		{
			name:      "wrapped API error is still recognised",
			err:       fmt.Errorf("outer: %w", apiErr(429, nil)),
			operation: "list things",
			want:      []string{"list things: rate limited (HTTP 429)"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := HandleAPIError(tt.err, tt.operation)
			if got == nil {
				t.Fatal("HandleAPIError returned nil for a non-nil error")
			}
			msg := got.Error()
			for _, w := range tt.want {
				if !strings.Contains(msg, w) {
					t.Errorf("message missing %q\ngot: %s", w, msg)
				}
			}
			for _, nw := range tt.notWant {
				if strings.Contains(msg, nw) {
					t.Errorf("message unexpectedly contains %q\ngot: %s", nw, msg)
				}
			}
			if tt.wantIs != nil && !errors.Is(got, tt.wantIs) {
				t.Errorf("errors.Is(%v, %v) = false", got, tt.wantIs)
			}
		})
	}
}

func TestHandleAPIErrorUnmappedStatusUnwraps(t *testing.T) {
	t.Parallel()

	orig := apiErr(409, nil)
	got := HandleAPIError(orig, "create thing")

	var target *runtime.APIError
	if !errors.As(got, &target) {
		t.Fatalf("errors.As did not find *runtime.APIError in %v", got)
	}
	if target.Code != 409 {
		t.Errorf("Code = %d, want 409", target.Code)
	}
}

// Every scope, CWPP and feature table entry must produce its specific message
// so a typo in a table key or value is caught.
func TestHandleAPIErrorScopeRequirements(t *testing.T) {
	t.Parallel()

	for op, scope := range scopeRequirements {
		t.Run(op, func(t *testing.T) {
			t.Parallel()

			msg := HandleAPIError(apiErr(403, nil), op).Error()
			if !strings.Contains(msg, "Required scope: "+scope) {
				t.Errorf("403 for %s missing scope %q\ngot: %s", op, scope, msg)
			}
			hasNote := strings.Contains(msg, "CWPP")
			if hasNote != cwppOperations[op] {
				t.Errorf("CWPP note present = %v, want %v", hasNote, cwppOperations[op])
			}
		})
	}
}

func TestCWPPOperationsHaveScopes(t *testing.T) {
	t.Parallel()

	for op := range cwppOperations {
		if _, ok := scopeRequirements[op]; !ok {
			t.Errorf("cwppOperations[%q] has no scopeRequirements entry, so the CWPP note is unreachable", op)
		}
	}
}

func TestHandleAPIErrorFeatureRequirements(t *testing.T) {
	t.Parallel()

	for op, feature := range featureRequirements {
		t.Run(op, func(t *testing.T) {
			t.Parallel()

			msg := HandleAPIError(apiErr(404, nil), op).Error()
			want := op + ": feature not available (HTTP 404)\n  Requires: " + feature
			if msg != want {
				t.Errorf("got %q, want %q", msg, want)
			}
		})
	}
}

func TestValidateFQLFilter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		filter  string
		wantErr bool
	}{
		{filter: "", wantErr: false},
		{filter: "severity:'high'", wantErr: false},
		{filter: "severity:'high'+status:'open'", wantErr: false},
		{filter: "score:>5", wantErr: false},
		{filter: "score:<5", wantErr: false},
		{filter: "name:~'prod'", wantErr: false},
		{filter: "status:!'closed'", wantErr: false},
		{filter: "score>5", wantErr: false},
		{filter: "severity", wantErr: true},
		{filter: "severity high", wantErr: true},
		{filter: "'high'", wantErr: true},
		{filter: "a+b", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.filter, func(t *testing.T) {
			t.Parallel()

			err := ValidateFQLFilter(tt.filter)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateFQLFilter(%q) error = %v, wantErr %v", tt.filter, err, tt.wantErr)
			}
			if err != nil {
				for _, w := range []string{fmt.Sprintf("invalid FQL filter %q", tt.filter), "missing operator and value", "--filter \"severity:'high'\""} {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("error missing %q\ngot: %s", w, err)
					}
				}
			}
		})
	}
}

func TestContainsAnyFold(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		s        string
		keywords []string
		want     bool
	}{
		{name: "case-insensitive match", s: "Access DENIED by policy", keywords: []string{"denied"}, want: true},
		{name: "any keyword matches", s: "rate limited", keywords: []string{"forbidden", "LIMITED"}, want: true},
		{name: "no match", s: "all good", keywords: []string{"error", "fail"}, want: false},
		{name: "no keywords", s: "anything", keywords: nil, want: false},
		{name: "empty keyword matches", s: "anything", keywords: []string{""}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := ContainsAnyFold(tt.s, tt.keywords...); got != tt.want {
				t.Errorf("ContainsAnyFold(%q, %q) = %v, want %v", tt.s, tt.keywords, got, tt.want)
			}
		})
	}
}

func TestFirstLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "single line", in: "boom", want: "boom"},
		{name: "first non-blank line trimmed", in: "\n\n  first  \nsecond", want: "first"},
		{name: "gofalcon payload suffix stripped", in: "[POST /x][403] opForbidden  &{Errors:[]}", want: "[POST /x][403] opForbidden"},
		{name: "payload marker at start kept", in: "&{Errors:[]}", want: "&{Errors:[]}"},
		{name: "empty string", in: "", want: ""},
		{name: "only whitespace returns input", in: " \n\t\n", want: " \n\t\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := FirstLine(tt.in); got != tt.want {
				t.Errorf("FirstLine(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
