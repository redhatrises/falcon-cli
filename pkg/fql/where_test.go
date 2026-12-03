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

package fql

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// fixedNow is the injected clock for relative-time tests. It is deliberately
// in a non-UTC zone to prove the output is normalised to UTC.
var fixedNow = time.Date(2026, 12, 3, 7, 30, 0, 0, time.FixedZone("EST", -5*3600))

func TestCompile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		terms []string
		want  string
	}{
		{name: "no terms", terms: nil, want: ""},
		{name: "equality", terms: []string{"severity=high"}, want: "severity:'high'"},
		{name: "field passes through unchanged", terms: []string{"Cloud_Provider=aws"}, want: "Cloud_Provider:'aws'"},
		{name: "dotted field", terms: []string{"resource.resource_id=i-123"}, want: "resource.resource_id:'i-123'"},
		{name: "list is OR", terms: []string{"severity=high,critical"}, want: "severity:['high','critical']"},
		{name: "list trims spaces", terms: []string{"severity= high , critical "}, want: "severity:['high','critical']"},
		{name: "NOT", terms: []string{"region__NOT=us-east-1"}, want: "region:!'us-east-1'"},
		{name: "NOT list", terms: []string{"region__NOT=us-east-1,us-west-2"}, want: "region:!['us-east-1','us-west-2']"},
		{name: "GT", terms: []string{"score__GT=5"}, want: "score:>'5'"},
		{name: "GTE", terms: []string{"score__GTE=5"}, want: "score:>='5'"},
		{name: "LT", terms: []string{"score__LT=5"}, want: "score:<'5'"},
		{name: "LTE", terms: []string{"score__LTE=5"}, want: "score:<='5'"},
		{name: "operator case-insensitive lower", terms: []string{"score__gte=5"}, want: "score:>='5'"},
		{name: "operator case-insensitive mixed", terms: []string{"region__Not=eu"}, want: "region:!'eu'"},
		{name: "field containing double underscore", terms: []string{"a__b__GT=1"}, want: "a__b:>'1'"},
		{name: "space around key", terms: []string{" severity =high"}, want: "severity:'high'"},
		{name: "value keeps later equals signs", terms: []string{"tag=k=v"}, want: "tag:'k=v'"},
		{name: "value with spaces", terms: []string{"name=my group"}, want: "name:'my group'"},
		{name: "single quote escaped", terms: []string{"name=O'Brien"}, want: `name:'O\'Brien'`},
		{name: "backslash escaped", terms: []string{`path=C:\temp`}, want: `path:'C:\\temp'`},
		{name: "backslash before quote", terms: []string{`v=a\'b`}, want: `v:'a\\\'b'`},
		{name: "FQL syntax in value is quoted", terms: []string{"name=a+b:'c'"}, want: `name:'a+b:\'c\''`},
		{name: "relative minutes", terms: []string{"created__GTE=-30m"}, want: "created:>='2026-12-03T12:00:00Z'"},
		{name: "relative hours", terms: []string{"created__GTE=-12h"}, want: "created:>='2026-12-03T00:30:00Z'"},
		{name: "relative days", terms: []string{"created__GTE=-7d"}, want: "created:>='2026-11-26T12:30:00Z'"},
		{name: "relative weeks", terms: []string{"created__LT=-2w"}, want: "created:<'2026-11-19T12:30:00Z'"},
		{name: "relative time on equality", terms: []string{"created=-1d"}, want: "created:'2026-12-02T12:30:00Z'"},
		{name: "relative time in list", terms: []string{"created=-1d,-2d"}, want: "created:['2026-12-02T12:30:00Z','2026-12-01T12:30:00Z']"},
		{name: "negative number is not a time", terms: []string{"score__GT=-5"}, want: "score:>'-5'"},
		{name: "unknown unit is not a time", terms: []string{"v=-5y"}, want: "v:'-5y'"},
		{name: "upper-case unit is not a time", terms: []string{"v=-5D"}, want: "v:'-5D'"},
		{
			name:  "multiple terms AND",
			terms: []string{"severity=high,critical", "cloud_provider=aws", "created__GTE=-7d"},
			want:  "severity:['high','critical']+cloud_provider:'aws'+created:>='2026-11-26T12:30:00Z'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Compile(tt.terms, fixedNow)
			if err != nil {
				t.Fatalf("Compile(%q) unexpected error: %v", tt.terms, err)
			}
			if got != tt.want {
				t.Errorf("Compile(%q)\n got: %s\nwant: %s", tt.terms, got, tt.want)
			}
		})
	}
}

func TestCompileErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		terms   []string
		badTerm string
		reason  string
	}{
		{name: "no equals", terms: []string{"severity"}, badTerm: "severity", reason: "missing '='"},
		{name: "empty term", terms: []string{""}, badTerm: "", reason: "missing '='"},
		{name: "empty field", terms: []string{"=high"}, badTerm: "=high", reason: "empty field name"},
		{name: "operator only", terms: []string{"__GT=5"}, badTerm: "__GT=5", reason: "empty field name"},
		{name: "unknown operator", terms: []string{"score__GTX=5"}, badTerm: "score__GTX=5", reason: `unknown operator "__GTX"`},
		{name: "empty operator suffix", terms: []string{"score__=5"}, badTerm: "score__=5", reason: `unknown operator "__"`},
		{name: "empty value", terms: []string{"severity="}, badTerm: "severity=", reason: "empty value"},
		{name: "empty list element", terms: []string{"severity=high,"}, badTerm: "severity=high,", reason: "empty value"},
		{name: "list with comparison", terms: []string{"score__GT=1,2"}, badTerm: "score__GT=1,2", reason: "single value"},
		{name: "FQL chars in field", terms: []string{"a:b=1"}, badTerm: "a:b=1", reason: "invalid field name"},
		{name: "plus in field", terms: []string{"a+b=1"}, badTerm: "a+b=1", reason: "invalid field name"},
		{name: "space inside field", terms: []string{"a b=1"}, badTerm: "a b=1", reason: "invalid field name"},
		{name: "relative time overflow", terms: []string{"t=-99999999999999w"}, badTerm: "t=-99999999999999w", reason: "out of range"},
		{name: "second term bad", terms: []string{"ok=1", "bad"}, badTerm: "bad", reason: "missing '='"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Compile(tt.terms, fixedNow)
			if err == nil {
				t.Fatalf("Compile(%q) = %q, want error", tt.terms, got)
			}
			if !errors.Is(err, ErrInvalidTerm) {
				t.Errorf("error %v does not wrap ErrInvalidTerm", err)
			}
			msg := err.Error()
			if !strings.Contains(msg, `"`+tt.badTerm+`"`) {
				t.Errorf("error %q does not name term %q", msg, tt.badTerm)
			}
			if !strings.Contains(msg, tt.reason) {
				t.Errorf("error %q does not contain reason %q", msg, tt.reason)
			}
		})
	}
}

func TestCombine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		filter string
		where  string
		want   string
	}{
		{name: "both empty", want: ""},
		{name: "filter only", filter: "severity:'high'", want: "severity:'high'"},
		{name: "where only", where: "region:'eu'", want: "region:'eu'"},
		{name: "AND filter is appended", filter: "a:'1'+b:'2'", where: "c:'3'", want: "a:'1'+b:'2'+c:'3'"},
		{name: "OR filter is grouped", filter: "a:'1',b:'2'", where: "c:'3'", want: "(a:'1',b:'2')+c:'3'"},
		{name: "filter whitespace trimmed", filter: "  a:'1'  ", where: "c:'3'", want: "a:'1'+c:'3'"},
		{name: "blank filter treated as empty", filter: "   ", where: "c:'3'", want: "c:'3'"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Combine(tt.filter, tt.where); got != tt.want {
				t.Errorf("Combine(%q, %q) = %q, want %q", tt.filter, tt.where, got, tt.want)
			}
		})
	}
}
