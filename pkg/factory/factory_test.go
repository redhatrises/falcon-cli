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

package factory

import (
	"errors"
	"testing"

	"github.com/spf13/viper"
	"github.com/zalando/go-keyring"
)

func TestConfigFuncClientSecretLookup(t *testing.T) {
	errLocked := errors.New("keychain is locked")

	tests := []struct {
		name string
		// viperValues are the values resolved from flags, env vars or the
		// config file.
		viperValues map[string]string
		// keychain maps a profile to its stored secret.
		keychain    map[string]string
		keychainErr error
		wantSecret  string
		wantErr     error
	}{
		{
			name:        "value from flag, env or config file wins over keychain",
			viperValues: map[string]string{"profile": "default", "default.client_id": "id", "default.client_secret": "from-viper"},
			keychain:    map[string]string{"default": "from-keychain"},
			wantSecret:  "from-viper",
		},
		{
			name:        "falls back to keychain for the active profile",
			viperValues: map[string]string{"profile": "prod", "prod.client_id": "id"},
			keychain:    map[string]string{"default": "default-secret", "prod": "prod-secret"},
			wantSecret:  "prod-secret",
		},
		{
			name:        "nothing in keychain leaves the secret empty",
			viperValues: map[string]string{"profile": "prod", "prod.client_id": "id"},
			keychain:    map[string]string{"default": "default-secret"},
		},
		{
			name:        "keychain error is surfaced",
			viperValues: map[string]string{"profile": "default", "default.client_id": "id"},
			keychainErr: errLocked,
			wantErr:     errLocked,
		},
		{
			name:        "keychain error is ignored when viper has the secret",
			viperValues: map[string]string{"profile": "default", "default.client_id": "id", "default.client_secret": "from-viper"},
			keychainErr: errLocked,
			wantSecret:  "from-viper",
		},
		{
			name:        "keychain is not read without a client ID",
			viperValues: map[string]string{"profile": "default"},
			keychainErr: errLocked,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			for k, v := range tt.viperValues {
				viper.Set(k, v)
			}

			if tt.keychainErr != nil {
				keyring.MockInitWithError(tt.keychainErr)
			} else {
				keyring.MockInit()
			}
			for profile, secret := range tt.keychain {
				if err := keyring.Set("falcon-cli", profile, secret); err != nil {
					t.Fatalf("seed keyring: %v", err)
				}
			}

			cfg, err := configFunc()()
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Config() error = %v, want %v", err, tt.wantErr)
			}
			if cfg.ClientSecret != tt.wantSecret {
				t.Errorf("ClientSecret = %q, want %q", cfg.ClientSecret, tt.wantSecret)
			}
		})
	}
}
