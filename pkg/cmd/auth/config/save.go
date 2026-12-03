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

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"gopkg.in/yaml.v3"
)

// profileEntry is how one profile is written to the config file. The client
// secret is left out when it is kept in the OS keychain.
type profileEntry struct {
	CID          string `yaml:"cid,omitempty"`
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret,omitempty"`
	MemberCID    string `yaml:"member_cid,omitempty"`
	Cloud        string `yaml:"cloud,omitempty"`
	BaseURL      string `yaml:"base_url,omitempty"`
}

// saveProfile stores the configured credentials. The client secret goes to the
// OS keychain unless --insecure-storage is set; when the keychain cannot be
// used it is written to the config file instead and a warning is printed. The
// secret itself is never printed.
func saveProfile(opts *Options) error {
	cfg := opts.Config
	profile := opts.Selector
	if profile == "" {
		profile = cfg.Profile
	}
	if profile == "" {
		profile = "default"
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return errors.New("client ID and client secret are required")
	}

	path, err := configFilePath()
	if err != nil {
		return err
	}

	location := path
	if !opts.InsecureStorage {
		if err := keychain.Set(profile, cfg.ClientSecret); err != nil {
			fmt.Fprintf(opts.IO.ErrOut, "Warning: %v\nThe client secret will be stored in plain text in %s instead.\n", err, path)
		} else {
			cfg.ClientSecret = ""
			location = "the OS keychain"
		}
	}

	if err := writeProfile(path, profile, cfg); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	fmt.Fprintf(opts.IO.ErrOut, "Saved profile %q to %s (client secret stored in %s)\n", profile, path, location)
	return nil
}

// configFilePath returns the config file in use, or $HOME/.falcon/config.yaml
// when none was loaded.
func configFilePath() (string, error) {
	if config.ConfigFile != "" {
		return config.ConfigFile, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w", err)
	}
	return filepath.Join(home, ".falcon", "config.yaml"), nil
}

// writeProfile writes cfg as the named profile into the YAML file at path and
// keeps any other profiles already stored there.
func writeProfile(path, profile string, cfg config.Config) error {
	path = filepath.Clean(path)
	profiles := map[string]any{}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := yaml.Unmarshal(data, &profiles); err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}
		if profiles == nil {
			profiles = map[string]any{}
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("reading %s: %w", path, err)
	}

	profiles[profile] = profileEntry{
		CID:          cfg.CID,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		MemberCID:    cfg.MemberCID,
		Cloud:        cfg.Cloud,
		BaseURL:      cfg.BaseURL,
	}

	out, err := yaml.Marshal(profiles)
	if err != nil {
		return fmt.Errorf("encoding config: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}
