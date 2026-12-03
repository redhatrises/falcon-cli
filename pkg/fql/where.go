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

// Package fql compiles the friendly --where shorthand into Falcon Query
// Language (FQL) filter expressions.
package fql

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrInvalidTerm is returned (wrapped) when a --where term cannot be compiled.
// The error message names the offending term and the reason.
var ErrInvalidTerm = errors.New("invalid --where term")

// fieldRe restricts field names to the characters used by Falcon FQL field
// names (e.g. "severity", "cloud_provider", "resource.resource_id"). This also
// keeps FQL syntax characters from leaking into the compiled filter.
var fieldRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]+$`)

// relativeTimeRe matches relative time values such as "-30m", "-12h", "-7d", "-2w".
var relativeTimeRe = regexp.MustCompile(`^-([0-9]+)([mhdw])$`)

var relativeUnits = map[string]time.Duration{
	"m": time.Minute,
	"h": time.Hour,
	"d": 24 * time.Hour,
	"w": 7 * 24 * time.Hour,
}

// operator describes how a suffix such as "__GTE" maps to FQL.
type operator struct {
	// prefix is placed between the field's ':' and the value (e.g. ">=").
	prefix string
	// allowList reports whether the operator accepts comma-separated values.
	allowList bool
}

// equals is the operator for a term without a "__OP" suffix.
var equals = operator{prefix: "", allowList: true}

// operators maps upper-cased "__OP" suffixes to FQL operators.
var operators = map[string]operator{
	"NOT": {prefix: "!", allowList: true},
	"GT":  {prefix: ">"},
	"GTE": {prefix: ">="},
	"LT":  {prefix: "<"},
	"LTE": {prefix: "<="},
}

// Compile turns --where terms into a single FQL expression. Each term has the
// form Field=value, Field=v1,v2 (OR), or Field__OP=value where OP is one of
// NOT, GT, GTE, LT, LTE (case-insensitive). Terms are ANDed with '+'. Relative
// time values (-30m, -12h, -7d, -2w) are resolved against now and rendered as
// UTC RFC3339 timestamps. An empty term list compiles to "".
func Compile(terms []string, now time.Time) (string, error) {
	clauses := make([]string, 0, len(terms))
	for _, term := range terms {
		clause, err := compileTerm(term, now)
		if err != nil {
			return "", fmt.Errorf("%w %q: %s", ErrInvalidTerm, term, err.Error())
		}
		clauses = append(clauses, clause)
	}
	return strings.Join(clauses, "+"), nil
}

// Combine ANDs a raw FQL filter with compiled --where terms. A filter that
// contains a comma (FQL OR) is wrapped in parentheses so the AND applies to
// the whole filter rather than only its last alternative.
func Combine(filter, where string) string {
	filter = strings.TrimSpace(filter)
	switch {
	case filter == "":
		return where
	case where == "":
		return filter
	case strings.Contains(filter, ","):
		return "(" + filter + ")+" + where
	default:
		return filter + "+" + where
	}
}

func compileTerm(term string, now time.Time) (string, error) {
	key, rawValue, ok := strings.Cut(term, "=")
	if !ok {
		return "", errors.New("missing '=' (expected Field=value)")
	}

	field, op, err := parseKey(strings.TrimSpace(key))
	if err != nil {
		return "", err
	}

	parts := strings.Split(rawValue, ",")
	if len(parts) > 1 && !op.allowList {
		return "", errors.New("comparison operators accept a single value")
	}

	values := make([]string, 0, len(parts))
	for _, part := range parts {
		v := strings.TrimSpace(part)
		if v == "" {
			return "", errors.New("empty value")
		}
		v, err = resolveRelativeTime(v, now)
		if err != nil {
			return "", err
		}
		values = append(values, quote(v))
	}

	if len(values) == 1 {
		return field + ":" + op.prefix + values[0], nil
	}
	return field + ":" + op.prefix + "[" + strings.Join(values, ",") + "]", nil
}

// parseKey splits "Field__OP" into the field name and operator.
func parseKey(key string) (string, operator, error) {
	field, op := key, equals
	if i := strings.LastIndex(key, "__"); i >= 0 {
		var suffix string
		var ok bool
		field, suffix = key[:i], key[i+2:]
		if op, ok = operators[strings.ToUpper(suffix)]; !ok {
			return "", operator{}, fmt.Errorf("unknown operator %q (use NOT, GT, GTE, LT, or LTE)", "__"+suffix)
		}
	}
	if field == "" {
		return "", operator{}, errors.New("empty field name")
	}
	if !fieldRe.MatchString(field) {
		return "", operator{}, fmt.Errorf("invalid field name %q (letters, digits, '_', '.', '-' only)", field)
	}
	return field, op, nil
}

// resolveRelativeTime converts values like "-7d" into an absolute UTC RFC3339
// timestamp relative to now. Other values are returned unchanged.
func resolveRelativeTime(v string, now time.Time) (string, error) {
	m := relativeTimeRe.FindStringSubmatch(v)
	if m == nil {
		return v, nil
	}
	unit := relativeUnits[m[2]]
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n > math.MaxInt64/int64(unit) {
		return "", fmt.Errorf("relative time %q is out of range", v)
	}
	return now.Add(-time.Duration(n) * unit).UTC().Format(time.RFC3339), nil
}

// quote wraps v in FQL single quotes, backslash-escaping embedded
// backslashes and single quotes.
func quote(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `'`, `\'`)
	return "'" + v + "'"
}
