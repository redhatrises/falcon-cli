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
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/zalando/go-keyring"
	"gopkg.in/yaml.v3"
)

const testSecret = "do-not-print-me"

func TestSaveProfile(t *testing.T) {
	tests := []struct {
		name            string
		keychainErr     error
		insecureStorage bool
		// wantInKeychain is true when the secret should be in the keychain and
		// absent from the file.
		wantInKeychain bool
		wantWarning    bool
	}{
		{
			name:           "keychain available stores secret in keychain",
			wantInKeychain: true,
		},
		{
			name:        "keychain unavailable falls back to file with a warning",
			keychainErr: errors.New("org.freedesktop.DBus.Error.ServiceUnknown"),
			wantWarning: true,
		},
		{
			name:            "insecure storage writes the file without touching the keychain",
			insecureStorage: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.keychainErr != nil {
				keyring.MockInitWithError(tt.keychainErr)
			} else {
				keyring.MockInit()
			}
			path := filepath.Join(t.TempDir(), ".falcon", "config.yaml")
			setConfigFile(t, path)

			var stderr bytes.Buffer
			opts := &Options{
				IO:              &iostreams.IOStreams{Out: &bytes.Buffer{}, ErrOut: &stderr},
				Config:          config.Config{ClientID: "id", ClientSecret: testSecret, Cloud: "eu-1"},
				InsecureStorage: tt.insecureStorage,
				Selector:        "prod",
			}
			if err := saveProfile(opts); err != nil {
				t.Fatalf("saveProfile() error = %v", err)
			}

			got := readProfiles(t, path)["prod"]
			if got.ClientID != "id" || got.Cloud != "eu-1" {
				t.Errorf("saved profile = %+v, want client_id id and cloud eu-1", got)
			}

			stored, kerr := keyring.Get("falcon-cli", "prod")
			if tt.wantInKeychain {
				if got.ClientSecret != "" {
					t.Error("client secret was written to the config file")
				}
				if kerr != nil || stored != testSecret {
					t.Errorf("keychain secret = %q, %v; want the secret", stored, kerr)
				}
			} else {
				if got.ClientSecret != testSecret {
					t.Errorf("file client_secret = %q, want the secret", got.ClientSecret)
				}
				if kerr == nil {
					t.Error("secret was stored in the keychain")
				}
			}

			if hasWarning := strings.Contains(stderr.String(), "Warning:"); hasWarning != tt.wantWarning {
				t.Errorf("warning printed = %v, want %v; stderr: %s", hasWarning, tt.wantWarning, stderr.String())
			}
			if strings.Contains(stderr.String(), testSecret) {
				t.Error("client secret was printed")
			}
		})
	}
}

func TestSaveProfileKeepsOtherProfiles(t *testing.T) {
	keyring.MockInit()
	path := filepath.Join(t.TempDir(), "config.yaml")
	setConfigFile(t, path)

	for _, profile := range []string{"default", "prod"} {
		opts := &Options{
			IO:       &iostreams.IOStreams{Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}},
			Config:   config.Config{ClientID: profile + "-id", ClientSecret: profile + "-secret"},
			Selector: profile,
		}
		if err := saveProfile(opts); err != nil {
			t.Fatalf("saveProfile(%s) error = %v", profile, err)
		}
	}

	profiles := readProfiles(t, path)
	for _, profile := range []string{"default", "prod"} {
		if profiles[profile].ClientID != profile+"-id" {
			t.Errorf("profile %s = %+v", profile, profiles[profile])
		}
		if secret, err := keyring.Get("falcon-cli", profile); err != nil || secret != profile+"-secret" {
			t.Errorf("keychain secret for %s = %q, %v", profile, secret, err)
		}
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("config file mode = %o, want 600", perm)
	}
}

func TestSaveProfileRequiresCredentials(t *testing.T) {
	keyring.MockInit()
	setConfigFile(t, filepath.Join(t.TempDir(), "config.yaml"))

	opts := &Options{
		IO:     &iostreams.IOStreams{Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}},
		Config: config.Config{ClientID: "id"},
	}
	if err := saveProfile(opts); err == nil {
		t.Fatal("saveProfile() error = nil, want an error for a missing client secret")
	}
}

func setConfigFile(t *testing.T, path string) {
	t.Helper()
	prev := config.ConfigFile
	config.ConfigFile = path
	t.Cleanup(func() { config.ConfigFile = prev })
}

func readProfiles(t *testing.T, path string) map[string]profileEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var profiles map[string]profileEntry
	if err := yaml.Unmarshal(data, &profiles); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	return profiles
}
