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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"gopkg.in/yaml.v3"
)

// apiVersion identifies the export file schema. Bump it when the layout of
// document changes in a way older versions of the CLI cannot read.
const apiVersion = "falcon-cli/v1"

// platforms are the platform names the policy APIs accept.
var platforms = []string{"Windows", "Mac", "Linux"}

// document is the portable, tenant-independent form of a policy. It holds
// only what is needed to recreate the policy elsewhere: no IDs, CIDs,
// timestamps, authors, host groups, IOA rule groups or enabled state.
type document struct {
	APIVersion string   `json:"apiVersion" yaml:"apiVersion"`
	Kind       string   `json:"kind" yaml:"kind"`
	Metadata   metadata `json:"metadata" yaml:"metadata"`
	Spec       spec     `json:"spec" yaml:"spec"`
}

type metadata struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

type spec struct {
	Platform   string     `json:"platform" yaml:"platform"`
	Categories []category `json:"categories" yaml:"categories"`
}

// category mirrors a settings category in the console. Only the setting IDs
// and values are sent back on import; the names are kept so the file reads
// well in a code review.
type category struct {
	Name     string    `json:"name" yaml:"name"`
	Settings []setting `json:"settings" yaml:"settings"`
}

type setting struct {
	ID    string `json:"id" yaml:"id"`
	Name  string `json:"name,omitempty" yaml:"name,omitempty"`
	Value any    `json:"value" yaml:"value"`
}

// newDocument builds the export document for policy p of family k.
func newDocument(k *kind, p *policy) (*document, error) {
	doc := &document{
		APIVersion: apiVersion,
		Kind:       k.docKind,
		Metadata:   metadata{Name: p.Name, Description: p.Description},
		Spec:       spec{Platform: p.PlatformName, Categories: []category{}},
	}
	for _, c := range p.Categories {
		if c == nil {
			continue
		}
		cat := category{Name: cmdutil.Deref(c.Name), Settings: []setting{}}
		for _, s := range c.Settings {
			if s == nil {
				continue
			}
			v, err := normalizeValue(s.Value)
			if err != nil {
				return nil, fmt.Errorf("setting %s: %w", cmdutil.Deref(s.ID), err)
			}
			cat.Settings = append(cat.Settings, setting{ID: cmdutil.Deref(s.ID), Name: cmdutil.Deref(s.Name), Value: v})
		}
		doc.Spec.Categories = append(doc.Spec.Categories, cat)
	}
	return doc, nil
}

// normalizeValue turns a setting value into plain maps, slices, strings,
// bools and numbers, so it serializes the same way as JSON and as YAML.
func normalizeValue(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// encode writes doc as YAML or JSON.
func encode(doc *document, format string) ([]byte, error) {
	switch format {
	case "yaml":
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(doc); err != nil {
			return nil, err
		}
		if err := enc.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case "json":
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(out, '\n'), nil
	default:
		return nil, fmt.Errorf("unsupported format %q: use yaml or json", format)
	}
}

// decode parses an export file. JSON is a subset of YAML, so one parser
// reads both. Unknown fields are rejected so that typos are not silently
// dropped.
func decode(data []byte) (*document, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var doc document
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse policy file: %w", err)
	}
	return &doc, nil
}

// validate checks that doc can be imported as a policy of family want.
func (d *document) validate(want *kind) error {
	var errs []error
	if d.APIVersion != apiVersion {
		errs = append(errs, fmt.Errorf("apiVersion is %q, expected %q", d.APIVersion, apiVersion))
	}
	switch {
	case d.Kind == "":
		errs = append(errs, errors.New("kind is missing"))
	case d.Kind != want.docKind:
		hint := ""
		if other := kindByDocKind(d.Kind); other != nil {
			hint = fmt.Sprintf(" (use 'falcon policies %s import' for this file)", other.name)
		}
		errs = append(errs, fmt.Errorf("kind is %q, expected %q%s", d.Kind, want.docKind, hint))
	}
	if strings.TrimSpace(d.Metadata.Name) == "" {
		errs = append(errs, errors.New("metadata.name is missing"))
	}
	if canonicalPlatform(d.Spec.Platform) == "" {
		errs = append(errs, fmt.Errorf("spec.platform is %q, expected one of %s", d.Spec.Platform, strings.Join(platforms, ", ")))
	}
	seen := map[string]bool{}
	for ci, c := range d.Spec.Categories {
		for si, s := range c.Settings {
			switch {
			case s.ID == "":
				errs = append(errs, fmt.Errorf("spec.categories[%d].settings[%d].id is missing", ci, si))
			case seen[s.ID]:
				errs = append(errs, fmt.Errorf("setting %q appears more than once", s.ID))
			}
			seen[s.ID] = true
			if s.Value == nil {
				errs = append(errs, fmt.Errorf("setting %q has no value", s.ID))
			}
		}
	}
	if len(errs) == 0 {
		return nil
	}
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return fmt.Errorf("invalid policy file:\n  %s", strings.Join(msgs, "\n  "))
}

// createRequest builds the API body that creates the policy described by d.
// Settings are flattened, as the create endpoints take a single list.
func (d *document) createRequest() (*models.PreventionCreatePolicyReqV1, error) {
	req := &models.PreventionCreatePolicyReqV1{
		Name:         cmdutil.Ptr(d.Metadata.Name),
		Description:  d.Metadata.Description,
		PlatformName: cmdutil.Ptr(canonicalPlatform(d.Spec.Platform)),
		Settings:     []*models.PreventionSettingReqV1{},
	}
	for _, c := range d.Spec.Categories {
		for _, s := range c.Settings {
			v, err := normalizeValue(s.Value)
			if err != nil {
				return nil, fmt.Errorf("setting %s: %w", s.ID, err)
			}
			req.Settings = append(req.Settings, &models.PreventionSettingReqV1{ID: cmdutil.Ptr(s.ID), Value: v})
		}
	}
	return req, nil
}

// canonicalPlatform returns the API spelling of platform, or "" if it is not
// a known platform. Matching ignores case so "windows" is accepted.
func canonicalPlatform(platform string) string {
	i := slices.IndexFunc(platforms, func(p string) bool { return strings.EqualFold(p, platform) })
	if i < 0 {
		return ""
	}
	return platforms[i]
}
