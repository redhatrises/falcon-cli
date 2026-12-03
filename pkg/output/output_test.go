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

package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

type row struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Region string `json:"region"`
	Score  string `json:"score"`
}

var rowDef = &TableDefinition{
	Headers: []string{"ID", "NAME", "REGION", "SCORE"},
	RowFunc: func(item any) []string {
		r, ok := item.(*row)
		if !ok {
			return nil
		}
		return []string{r.ID, r.Name, r.Region, r.Score}
	},
}

func sampleRows() []*row {
	return []*row{
		{ID: "a1", Name: "alpha", Region: "us-east-1", Score: "10"},
		{ID: "b2", Name: "Bravo", Region: "eu-west-1", Score: "9"},
		{ID: "c3", Name: "charlie", Region: "us-west-2", Score: "100"},
	}
}

func render(t *testing.T, p Printer, data any) string {
	t.Helper()
	var buf bytes.Buffer
	if err := p.Print(&buf, data); err != nil {
		t.Fatalf("Print: %v", err)
	}
	return buf.String()
}

func TestNewPrinterSelectsFormat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		format Format
		want   Printer
	}{
		{format: FormatJSON, want: &jsonPrinter{}},
		{format: FormatJSONL, want: &jsonlPrinter{}},
		{format: FormatTOON, want: &toonPrinter{}},
		{format: FormatTable, want: &tablePrinter{}},
		{format: "", want: &tablePrinter{}},
		{format: "yaml", want: &tablePrinter{}},
	}

	for _, tt := range tests {
		t.Run(string(tt.format), func(t *testing.T) {
			t.Parallel()

			got := NewPrinter(tt.format, rowDef)
			if reflect.TypeOf(got) != reflect.TypeOf(tt.want) {
				t.Errorf("NewPrinter(%q) = %T, want %T", tt.format, got, tt.want)
			}
		})
	}
}

func TestNewPrinterTableOptionDefaults(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		opts []*TableOptions
		want TableOptions
	}{
		{name: "no options", opts: nil, want: TableOptions{MaxColWidth: 50}},
		{name: "nil options", opts: []*TableOptions{nil}, want: TableOptions{MaxColWidth: 50}},
		{name: "explicit width kept", opts: []*TableOptions{{MaxColWidth: 8}}, want: TableOptions{MaxColWidth: 8}},
		{name: "no-truncate keeps zero width", opts: []*TableOptions{{NoTruncate: true}}, want: TableOptions{NoTruncate: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p, ok := NewPrinter(FormatTable, rowDef, tt.opts...).(*tablePrinter)
			if !ok {
				t.Fatal("expected *tablePrinter")
			}
			if !reflect.DeepEqual(*p.opts, tt.want) {
				t.Errorf("opts = %+v, want %+v", *p.opts, tt.want)
			}
		})
	}
}

func TestTablePrinter(t *testing.T) {
	t.Parallel()

	long := &row{ID: "x", Name: strings.Repeat("n", 12), Region: "r", Score: "1"}

	tests := []struct {
		name string
		opts *TableOptions
		data any
		want string
	}{
		{
			name: "slice with headers",
			data: sampleRows(),
			want: "ID  NAME     REGION     SCORE\n" +
				"a1  alpha    us-east-1  10\n" +
				"b2  Bravo    eu-west-1  9\n" +
				"c3  charlie  us-west-2  100\n",
		},
		{
			name: "no headers",
			opts: &TableOptions{NoHeaders: true},
			data: sampleRows()[:1],
			want: "a1  alpha  us-east-1  10\n",
		},
		{
			name: "column selection is case-insensitive and ordered by request",
			opts: &TableOptions{Columns: []string{"score", " Id "}},
			data: sampleRows()[:2],
			want: "SCORE  ID\n10     a1\n9      b2\n",
		},
		{
			name: "unknown columns are ignored",
			opts: &TableOptions{Columns: []string{"nope", "name"}},
			data: sampleRows()[:1],
			want: "NAME\nalpha\n",
		},
		{
			name: "only unknown columns prints blank rows and no header",
			opts: &TableOptions{Columns: []string{"nope"}},
			data: sampleRows()[:1],
			want: "\n",
		},
		{
			name: "truncates to max width with ellipsis",
			opts: &TableOptions{MaxColWidth: 5, Columns: []string{"name"}, NoHeaders: true},
			data: []*row{long},
			want: "nnnn…\n",
		},
		{
			name: "no-truncate prints full value",
			opts: &TableOptions{NoTruncate: true, Columns: []string{"name"}, NoHeaders: true},
			data: []*row{long},
			want: strings.Repeat("n", 12) + "\n",
		},
		{
			name: "single item is printed as one row",
			opts: &TableOptions{NoHeaders: true},
			data: sampleRows()[0],
			want: "a1  alpha  us-east-1  10\n",
		},
		{
			name: "pointer to slice is dereferenced",
			opts: &TableOptions{NoHeaders: true, Columns: []string{"id"}},
			data: func() *[]*row { r := sampleRows(); return &r }(),
			want: "a1\nb2\nc3\n",
		},
		{
			name: "empty slice prints header only",
			data: []*row{},
			want: "ID  NAME  REGION  SCORE\n",
		},
		{
			name: "nil data prints header and a padded empty row",
			data: nil,
			want: "ID  NAME  REGION  SCORE\n" + strings.Repeat(" ", 18) + "\n",
		},
		{
			name: "rows the RowFunc rejects are padded blanks",
			opts: &TableOptions{NoHeaders: true},
			data: []string{"ignored"},
			want: strings.Repeat(" ", 6) + "\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := render(t, NewPrinter(FormatTable, rowDef, tt.opts), tt.data)
			if got != tt.want {
				t.Errorf("got:\n%q\nwant:\n%q", got, tt.want)
			}
		})
	}
}

func TestTablePrinterNilDefinition(t *testing.T) {
	t.Parallel()

	if got := render(t, NewPrinter(FormatTable, nil), sampleRows()); got != "" {
		t.Errorf("got %q, want empty output", got)
	}
}

func TestJSONPrinter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data any
		want string
	}{
		{name: "indented array", data: sampleRows()[:1], want: "[\n  {\n    \"id\": \"a1\",\n    \"name\": \"alpha\",\n    \"region\": \"us-east-1\",\n    \"score\": \"10\"\n  }\n]\n"},
		{name: "empty slice", data: []*row{}, want: "[]\n"},
		{name: "nil", data: nil, want: "null\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := render(t, NewPrinter(FormatJSON, rowDef), tt.data); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJSONLPrinter(t *testing.T) {
	t.Parallel()

	rows := sampleRows()

	tests := []struct {
		name      string
		data      any
		wantLines []string
	}{
		{
			name: "one object per line",
			data: rows[:2],
			wantLines: []string{
				`{"id":"a1","name":"alpha","region":"us-east-1","score":"10"}`,
				`{"id":"b2","name":"Bravo","region":"eu-west-1","score":"9"}`,
			},
		},
		{name: "pointer to slice", data: &[]int{1, 2}, wantLines: []string{"1", "2"}},
		{name: "single object", data: rows[0], wantLines: []string{`{"id":"a1","name":"alpha","region":"us-east-1","score":"10"}`}},
		{name: "empty slice prints nothing", data: []*row{}, wantLines: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := render(t, NewPrinter(FormatJSONL, rowDef), tt.data)
			var lines []string
			for line := range strings.SplitSeq(strings.TrimSuffix(got, "\n"), "\n") {
				if line != "" {
					lines = append(lines, line)
				}
			}
			if !reflect.DeepEqual(lines, tt.wantLines) {
				t.Errorf("lines = %q, want %q", lines, tt.wantLines)
			}
			for _, line := range lines {
				if !json.Valid([]byte(line)) {
					t.Errorf("line is not valid JSON: %q", line)
				}
			}
		})
	}
}

func TestPrinterEncodingErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		format Format
		data   any
	}{
		{format: FormatJSON, data: math.Inf(1)},
		{format: FormatJSONL, data: []float64{math.NaN()}},
		{format: FormatTOON, data: func() {}},
	}

	for _, tt := range tests {
		t.Run(string(tt.format), func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer
			if err := NewPrinter(tt.format, nil).Print(&buf, tt.data); err == nil {
				t.Errorf("expected an encoding error, got output %q", buf.String())
			}
		})
	}
}

type failWriter struct{}

var errWrite = errors.New("write failed")

func (failWriter) Write([]byte) (int, error) { return 0, errWrite }

func TestToonPrinterWriteError(t *testing.T) {
	t.Parallel()

	err := NewPrinter(FormatTOON, nil).Print(failWriter{}, map[string]string{"a": "b"})
	if !errors.Is(err, errWrite) {
		t.Errorf("error = %v, want %v", err, errWrite)
	}
}

func TestToonPrinterValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data any
		want string
	}{
		{name: "float", data: map[string]float64{"x": 1.5}, want: "x: 1.5\n"},
		{name: "bool and null", data: map[string]any{"ok": true}, want: "ok: true\n"},
		{name: "nested object", data: map[string]map[string]string{"a": {"b": "c"}}, want: "a:\n  b: c\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := render(t, NewPrinter(FormatTOON, nil), tt.data); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTruncate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		max  int
		want string
	}{
		{in: "hello", max: 0, want: "hello"},
		{in: "hello", max: -1, want: "hello"},
		{in: "hello", max: 5, want: "hello"},
		{in: "hello", max: 4, want: "hel…"},
		{in: "héllo wörld", max: 6, want: "héllo…"},
		{in: "ab", max: 1, want: "…"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()

			if got := truncate(tt.in, tt.max); got != tt.want {
				t.Errorf("truncate(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
			}
		})
	}
}

func ids(rows []*row) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.ID
	}
	return out
}

func TestFilterAndSort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		opts *FilterOptions
		want []string
	}{
		{name: "nil options returns input", opts: nil, want: []string{"a1", "b2", "c3"}},
		{name: "empty options returns input", opts: &FilterOptions{}, want: []string{"a1", "b2", "c3"}},
		{name: "grep is case-insensitive", opts: &FilterOptions{Grep: "BRAVO"}, want: []string{"b2"}},
		{name: "grep matches any column", opts: &FilterOptions{Grep: "us-"}, want: []string{"a1", "c3"}},
		{name: "grep with no match", opts: &FilterOptions{Grep: "zzz"}, want: []string{}},
		{name: "sort by string ascending", opts: &FilterOptions{SortBy: "region"}, want: []string{"b2", "a1", "c3"}},
		{name: "sort by string descending", opts: &FilterOptions{SortBy: "-region"}, want: []string{"c3", "a1", "b2"}},
		{name: "sort header is case-insensitive", opts: &FilterOptions{SortBy: " Region "}, want: []string{"b2", "a1", "c3"}},
		{name: "sort numeric ascending", opts: &FilterOptions{SortBy: "score"}, want: []string{"b2", "a1", "c3"}},
		{name: "sort numeric descending", opts: &FilterOptions{SortBy: "-score"}, want: []string{"c3", "a1", "b2"}},
		{name: "sort is byte-wise so uppercase first", opts: &FilterOptions{SortBy: "name"}, want: []string{"b2", "a1", "c3"}},
		{name: "unknown sort column keeps order", opts: &FilterOptions{SortBy: "nope"}, want: []string{"a1", "b2", "c3"}},
		{name: "grep then sort", opts: &FilterOptions{Grep: "us-", SortBy: "-score"}, want: []string{"c3", "a1"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			input := sampleRows()
			before := ids(input)
			got := FilterAndSort(input, rowDef, tt.opts)
			if g := ids(got); !reflect.DeepEqual(g, tt.want) {
				t.Errorf("got %q, want %q", g, tt.want)
			}
			if after := ids(input); !reflect.DeepEqual(after, before) {
				t.Errorf("input slice was reordered: %q -> %q", before, after)
			}
		})
	}
}

func TestFilterAndSortNilDefinition(t *testing.T) {
	t.Parallel()

	input := sampleRows()
	got := FilterAndSort(input, nil, &FilterOptions{Grep: "alpha", SortBy: "id"})
	if !reflect.DeepEqual(ids(got), ids(input)) {
		t.Errorf("got %q, want input unchanged", ids(got))
	}
}

func TestFilterAndSortMixedNumericAndText(t *testing.T) {
	t.Parallel()

	input := []*row{
		{ID: "1", Score: "n/a"},
		{ID: "2", Score: "5"},
		{ID: "3", Score: "10"},
	}
	got := ids(FilterAndSort(input, rowDef, &FilterOptions{SortBy: "score"}))
	if want := []string{"2", "3", "1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFilterAndSortShortRows(t *testing.T) {
	t.Parallel()

	def := &TableDefinition{
		Headers: []string{"A", "B"},
		RowFunc: func(item any) []string {
			s, ok := item.(string)
			if !ok || s == "" {
				return nil
			}
			return []string{"x", s}
		},
	}
	got := FilterAndSort([]string{"b", "", "a"}, def, &FilterOptions{SortBy: "b"})
	if want := []string{"", "a", "b"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
