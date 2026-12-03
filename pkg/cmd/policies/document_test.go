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

package policies

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/models"
	"gopkg.in/yaml.v3"
)

// apiPolicy is a prevention policy as the API returns it, including the
// tenant-specific fields that export must drop.
const apiPolicy = `{
  "id": "0123456789abcdef0123456789abcdef",
  "cid": "fedcba9876543210fedcba9876543210",
  "name": "Baseline",
  "description": "Org baseline",
  "platform_name": "Windows",
  "enabled": true,
  "created_by": "someone@example.com",
  "created_timestamp": "2026-01-02T03:04:05Z",
  "modified_by": "someone@example.com",
  "modified_timestamp": "2026-02-03T04:05:06Z",
  "groups": [{"id": "g1", "name": "Servers"}],
  "ioa_rule_groups": [],
  "prevention_settings": [
    {"name": "Cloud Machine Learning", "settings": [
      {"id": "CloudAntiMalware", "name": "Cloud Anti-malware", "type": "mlslider",
       "description": "long text", "value": {"detection": "MODERATE", "prevention": "CAUTIOUS"}}
    ]},
    {"name": "Execution Blocking", "settings": [
      {"id": "CustomBlacklisting", "name": "Custom Blocking", "type": "toggle", "value": {"enabled": true}},
      {"id": "PreventSuspiciousProcesses", "name": "Suspicious Processes", "type": "toggle", "value": {"enabled": false}}
    ]}
  ]
}`

func mustAPIPolicy(t *testing.T) *policy {
	t.Helper()
	var p models.PreventionPolicyV1
	if err := json.Unmarshal([]byte(apiPolicy), &p); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	pg := preventionPage(&models.PreventionRespV1{Resources: []*models.PreventionPolicyV1{&p}})
	if len(pg.policies) != 1 {
		t.Fatalf("got %d policies, want 1", len(pg.policies))
	}
	return pg.policies[0]
}

// settingValues flattens the API categories into setting ID to value.
func settingValues(t *testing.T, cats []*models.PreventionCategoryRespV1) map[string]any {
	t.Helper()
	out := map[string]any{}
	for _, c := range cats {
		for _, s := range c.Settings {
			v, err := normalizeValue(s.Value)
			if err != nil {
				t.Fatalf("normalize %s: %v", *s.ID, err)
			}
			out[*s.ID] = v
		}
	}
	return out
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"yaml", "json"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			orig := mustAPIPolicy(t)

			doc, err := newDocument(preventionKind, orig)
			if err != nil {
				t.Fatalf("newDocument: %v", err)
			}
			data, err := encode(doc, format)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			for _, leaked := range []string{orig.ID, "fedcba98", "someone@example.com", "2026-", "Servers", "long text"} {
				if strings.Contains(string(data), leaked) {
					t.Errorf("export contains tenant-specific value %q:\n%s", leaked, data)
				}
			}
			assertKeys(t, data)

			back, err := decode(data)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if err := back.validate(preventionKind); err != nil {
				t.Fatalf("validate: %v", err)
			}
			req, err := back.createRequest()
			if err != nil {
				t.Fatalf("createRequest: %v", err)
			}

			if *req.Name != orig.Name || req.Description != orig.Description || *req.PlatformName != orig.PlatformName {
				t.Errorf("got name=%q desc=%q platform=%q", *req.Name, req.Description, *req.PlatformName)
			}
			if req.CloneID != "" {
				t.Errorf("clone_id must not be set, got %q", req.CloneID)
			}
			got := map[string]any{}
			for _, s := range req.Settings {
				got[*s.ID] = s.Value
			}
			if want := settingValues(t, orig.Categories); !reflect.DeepEqual(got, want) {
				t.Errorf("settings differ after round trip\n got: %v\nwant: %v", got, want)
			}
		})
	}
}

// assertKeys checks that the export holds exactly the portable fields.
func assertKeys(t *testing.T, data []byte) {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal export: %v", err)
	}
	keys := func(v any) []string {
		obj, _ := v.(map[string]any)
		out := make([]string, 0, len(obj))
		for k := range obj {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	for path, want := range map[string][]string{
		"":         {"apiVersion", "kind", "metadata", "spec"},
		"metadata": {"description", "name"},
		"spec":     {"categories", "platform"},
	} {
		v := any(m)
		if path != "" {
			v = m[path]
		}
		if got := keys(v); !reflect.DeepEqual(got, want) {
			t.Errorf("keys of %q = %v, want %v", path, got, want)
		}
	}
}

func TestExportShape(t *testing.T) {
	t.Parallel()
	doc, err := newDocument(responseKind, mustAPIPolicy(t))
	if err != nil {
		t.Fatalf("newDocument: %v", err)
	}
	data, err := encode(doc, "yaml")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	for _, want := range []string{
		"apiVersion: falcon-cli/v1\nkind: ResponsePolicy\nmetadata:\n  name: Baseline\n",
		"  platform: Windows\n",
		"        - id: CloudAntiMalware\n          name: Cloud Anti-malware\n          value:\n            detection: MODERATE\n",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("export missing %q:\n%s", want, data)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	valid := func() *document {
		return &document{
			APIVersion: apiVersion,
			Kind:       preventionKind.docKind,
			Metadata:   metadata{Name: "P"},
			Spec: spec{Platform: "Linux", Categories: []category{{
				Name:     "C",
				Settings: []setting{{ID: "A", Value: map[string]any{"enabled": true}}},
			}}},
		}
	}
	tests := []struct {
		name    string
		mutate  func(d *document)
		wantErr string
	}{
		{name: "valid", mutate: func(*document) {}},
		{name: "platform case is normalized", mutate: func(d *document) { d.Spec.Platform = "linux" }},
		{name: "no settings", mutate: func(d *document) { d.Spec.Categories = nil }},
		{name: "wrong schema", mutate: func(d *document) { d.APIVersion = "falcon-cli/v9" }, wantErr: `apiVersion is "falcon-cli/v9"`},
		{name: "missing kind", mutate: func(d *document) { d.Kind = "" }, wantErr: "kind is missing"},
		{name: "other family", mutate: func(d *document) { d.Kind = "ResponsePolicy" }, wantErr: "use 'falcon policies response import'"},
		{name: "unknown kind", mutate: func(d *document) { d.Kind = "FirewallPolicy" }, wantErr: `kind is "FirewallPolicy"`},
		{name: "missing name", mutate: func(d *document) { d.Metadata.Name = " " }, wantErr: "metadata.name is missing"},
		{name: "missing platform", mutate: func(d *document) { d.Spec.Platform = "" }, wantErr: "spec.platform"},
		{name: "bad platform", mutate: func(d *document) { d.Spec.Platform = "BeOS" }, wantErr: "expected one of Windows, Mac, Linux"},
		{name: "missing setting id", mutate: func(d *document) { d.Spec.Categories[0].Settings[0].ID = "" }, wantErr: "settings[0].id is missing"},
		{name: "missing value", mutate: func(d *document) { d.Spec.Categories[0].Settings[0].Value = nil }, wantErr: `setting "A" has no value`},
		{
			name: "duplicate setting",
			mutate: func(d *document) {
				d.Spec.Categories = append(d.Spec.Categories, d.Spec.Categories[0])
			},
			wantErr: `setting "A" appears more than once`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := valid()
			tt.mutate(d)
			err := d.validate(preventionKind)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && err == nil:
				t.Fatalf("expected error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestDecode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{name: "yaml", input: "apiVersion: falcon-cli/v1\nkind: PreventionPolicy\nmetadata: {name: P}\nspec: {platform: Mac, categories: []}\n"},
		{name: "json", input: `{"apiVersion":"falcon-cli/v1","kind":"PreventionPolicy","metadata":{"name":"P"},"spec":{"platform":"Mac","categories":[]}}`},
		{name: "unknown field", input: "apiVersion: falcon-cli/v1\nkind: PreventionPolicy\nid: abc\n", wantErr: "field id not found"},
		{name: "not a document", input: "- a\n- b\n", wantErr: "parse policy file"},
		{name: "empty", input: "", wantErr: "parse policy file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := decode([]byte(tt.input))
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("error %v does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestExportFormat(t *testing.T) {
	t.Parallel()
	tests := []struct {
		flag, file, want string
		wantErr          bool
	}{
		{want: "yaml"},
		{file: "p.json", want: "json"},
		{file: "p.JSON", want: "json"},
		{file: "p.yml", want: "yaml"},
		{flag: "json", file: "p.yaml", want: "json"},
		{flag: "YML", want: "yaml"},
		{flag: "xml", wantErr: true},
	}
	for _, tt := range tests {
		got, err := exportFormat(tt.flag, tt.file)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("exportFormat(%q, %q) = %q, %v; want %q, err=%v", tt.flag, tt.file, got, err, tt.want, tt.wantErr)
		}
	}
}
