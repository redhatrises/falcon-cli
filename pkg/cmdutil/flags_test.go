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
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/spf13/cobra"

	"github.com/crowdstrike/falcon-cli/pkg/output"
)

// newTestCmd returns a command whose RunE records that it ran.
func newTestCmd(ran *bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "test",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, _ []string) error {
			*ran = true
			return nil
		},
	}
	return cmd
}

func execute(cmd *cobra.Command, args ...string) error {
	cmd.SetArgs(args)
	return cmd.Execute()
}

func TestAddFilterFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		want    string
		wantErr string
		wantRan bool
	}{
		{name: "unset", args: nil, want: "", wantRan: true},
		{name: "valid filter", args: []string{"--filter", "severity:'high'"}, want: "severity:'high'", wantRan: true},
		{name: "bare field rejected before RunE", args: []string{"--filter", "severity"}, want: "severity", wantErr: "invalid FQL filter"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var ran bool
			var filter string
			cmd := newTestCmd(&ran)
			AddFilterFlag(cmd, &filter)

			err := execute(cmd, tt.args...)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
			if filter != tt.want {
				t.Errorf("filter = %q, want %q", filter, tt.want)
			}
			if ran != tt.wantRan {
				t.Errorf("RunE ran = %v, want %v", ran, tt.wantRan)
			}
		})
	}
}

func TestAddFilterFlagChainsExistingPreRunE(t *testing.T) {
	t.Parallel()

	errPrev := errors.New("previous PreRunE failed")

	tests := []struct {
		name       string
		args       []string
		wantErr    error
		wantPrevOK bool
	}{
		{name: "previous hook runs after validation", args: []string{"--filter", "a:'b'"}, wantErr: errPrev, wantPrevOK: true},
		{name: "previous hook skipped when validation fails", args: []string{"--filter", "a"}, wantPrevOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var ran, prevRan bool
			var filter string
			cmd := newTestCmd(&ran)
			cmd.PreRunE = func(_ *cobra.Command, _ []string) error {
				prevRan = true
				return errPrev
			}
			AddFilterFlag(cmd, &filter)

			err := execute(cmd, tt.args...)
			if err == nil {
				t.Fatal("expected an error")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
			if prevRan != tt.wantPrevOK {
				t.Errorf("previous PreRunE ran = %v, want %v", prevRan, tt.wantPrevOK)
			}
			if ran {
				t.Error("RunE ran despite a PreRunE error")
			}
		})
	}
}

func TestAddPaginationFlags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantLimit  int64
		wantOffset int64
	}{
		{name: "defaults", args: nil, wantLimit: 25, wantOffset: 0},
		{name: "overrides", args: []string{"--limit", "5", "--offset", "10"}, wantLimit: 5, wantOffset: 10},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var ran bool
			var limit, offset int64
			cmd := newTestCmd(&ran)
			AddPaginationFlags(cmd, &limit, &offset, 25)

			if err := execute(cmd, tt.args...); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if limit != tt.wantLimit || offset != tt.wantOffset {
				t.Errorf("limit, offset = %d, %d; want %d, %d", limit, offset, tt.wantLimit, tt.wantOffset)
			}
		})
	}
}

func TestSimpleStringFlags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		register func(*cobra.Command, *string)
		flag     string
		def      string
	}{
		{name: "sort", register: AddSortFlag, flag: "sort", def: ""},
		{name: "output", register: AddOutputFlag, flag: "output", def: "table"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var ran bool
			var v string
			cmd := newTestCmd(&ran)
			tt.register(cmd, &v)

			if err := execute(cmd); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if v != tt.def {
				t.Errorf("default = %q, want %q", v, tt.def)
			}

			cmd = newTestCmd(&ran)
			tt.register(cmd, &v)
			if err := execute(cmd, "--"+tt.flag, "custom"); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if v != "custom" {
				t.Errorf("value = %q, want %q", v, "custom")
			}
		})
	}
}

func TestAddIDsFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		required bool
		args     []string
		want     []string
		wantErr  string
	}{
		{name: "optional and unset", required: false, args: nil, want: nil},
		{name: "required and unset", required: true, args: nil, wantErr: `required flag(s) "ids" not set`},
		{name: "comma separated", required: true, args: []string{"--ids", "a,b"}, want: []string{"a", "b"}},
		{name: "repeated", required: false, args: []string{"--ids", "a", "--ids", "b"}, want: []string{"a", "b"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var ran bool
			var ids []string
			cmd := newTestCmd(&ran)
			AddIDsFlag(cmd, &ids, tt.required)

			err := execute(cmd, tt.args...)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(ids, tt.want) {
				t.Errorf("ids = %q, want %q", ids, tt.want)
			}
		})
	}
}

func TestAddTableFormattingFlags(t *testing.T) {
	t.Parallel()

	var ran bool
	var opts TableFormattingOptions
	cmd := newTestCmd(&ran)
	AddTableFormattingFlags(cmd, &opts)

	if err := execute(cmd); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := TableFormattingOptions{MaxColWidth: 50}
	if opts != want {
		t.Errorf("defaults = %+v, want %+v", opts, want)
	}

	cmd = newTestCmd(&ran)
	AddTableFormattingFlags(cmd, &opts)
	if err := execute(cmd, "--no-truncate", "--max-col-width", "10", "--columns", "id,name", "--no-headers"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want = TableFormattingOptions{NoTruncate: true, MaxColWidth: 10, Columns: "id,name", NoHeaders: true}
	if opts != want {
		t.Errorf("parsed = %+v, want %+v", opts, want)
	}
}

func TestToOutputTableOptions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   TableFormattingOptions
		want output.TableOptions
	}{
		{
			name: "custom width kept",
			in:   TableFormattingOptions{MaxColWidth: 12},
			want: output.TableOptions{MaxColWidth: 12},
		},
		{
			name: "no-truncate forces width 0",
			in:   TableFormattingOptions{NoTruncate: true, MaxColWidth: 12},
			want: output.TableOptions{NoTruncate: true, MaxColWidth: 0},
		},
		{
			name: "columns trimmed and empties dropped",
			in:   TableFormattingOptions{Columns: " id , ,name,", NoHeaders: true, MaxColWidth: 50},
			want: output.TableOptions{Columns: []string{"id", "name"}, NoHeaders: true, MaxColWidth: 50},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := tt.in.ToOutputTableOptions()
			if !reflect.DeepEqual(*got, tt.want) {
				t.Errorf("got %+v, want %+v", *got, tt.want)
			}
		})
	}
}

func TestClientFilterFlags(t *testing.T) {
	t.Parallel()

	var ran bool
	var opts ClientFilterOptions
	cmd := newTestCmd(&ran)
	AddClientFilterFlags(cmd, &opts)

	if err := execute(cmd, "--grep", "prod", "--sort-by", "-region"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := opts.ToFilterOptions()
	want := &output.FilterOptions{Grep: "prod", SortBy: "-region"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ToFilterOptions() = %+v, want %+v", got, want)
	}
}

func TestFormatDate(t *testing.T) {
	t.Parallel()

	ts := strfmt.DateTime(time.Date(2026, time.March, 4, 23, 59, 0, 0, time.UTC))
	zero := strfmt.DateTime(time.Time{})

	tests := []struct {
		name string
		in   *strfmt.DateTime
		want string
	}{
		{name: "nil", in: nil, want: ""},
		{name: "zero time", in: &zero, want: ""},
		{name: "date only", in: &ts, want: "2026-03-04"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := FormatDate(tt.in); got != tt.want {
				t.Errorf("FormatDate() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPointerHelpers(t *testing.T) {
	t.Parallel()

	t.Run("Int64Ptr", func(t *testing.T) {
		t.Parallel()
		if p := Int64Ptr(42); p == nil || *p != 42 {
			t.Errorf("Int64Ptr(42) = %v", p)
		}
	})

	t.Run("Int32Ptr", func(t *testing.T) {
		t.Parallel()
		if p := Int32Ptr(-7); p == nil || *p != -7 {
			t.Errorf("Int32Ptr(-7) = %v", p)
		}
	})

	t.Run("Ptr returns a pointer to a copy", func(t *testing.T) {
		t.Parallel()
		v := "x"
		p := Ptr(v)
		if p == &v || *p != "x" {
			t.Errorf("Ptr(%q) = %p (%q), want a new pointer to %q", v, p, *p, "x")
		}
		if b := Ptr(false); b == nil || *b {
			t.Errorf("Ptr(false) = %v", b)
		}
	})

	t.Run("Deref", func(t *testing.T) {
		t.Parallel()
		if got := Deref[string](nil); got != "" {
			t.Errorf("Deref[string](nil) = %q", got)
		}
		if got := Deref[int64](nil); got != 0 {
			t.Errorf("Deref[int64](nil) = %d", got)
		}
		if got := Deref(Ptr("v")); got != "v" {
			t.Errorf("Deref(Ptr(v)) = %q", got)
		}
	})

	stringPtrTests := []struct {
		name string
		fn   func(string) *string
	}{
		{name: "StringPtr", fn: StringPtr},
		{name: "StringPtrOrNil", fn: StringPtrOrNil},
	}
	for _, tt := range stringPtrTests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if p := tt.fn(""); p != nil {
				t.Errorf("%s(\"\") = %q, want nil", tt.name, *p)
			}
			if p := tt.fn("a"); p == nil || *p != "a" {
				t.Errorf("%s(\"a\") = %v", tt.name, p)
			}
		})
	}
}
