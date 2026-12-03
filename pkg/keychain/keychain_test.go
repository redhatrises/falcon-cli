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

package keychain

import (
	"errors"
	"testing"

	"github.com/zalando/go-keyring"
)

var errLocked = errors.New("keychain is locked")

func TestGet(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T)
		profile string
		want    string
		wantErr error
	}{
		{
			name: "stored secret is returned",
			setup: func(t *testing.T) {
				keyring.MockInit()
				if err := keyring.Set(service, "prod", "s3cret"); err != nil {
					t.Fatalf("seed keyring: %v", err)
				}
			},
			profile: "prod",
			want:    "s3cret",
		},
		{
			name: "empty profile reads the default account",
			setup: func(t *testing.T) {
				keyring.MockInit()
				if err := keyring.Set(service, defaultProfile, "s3cret"); err != nil {
					t.Fatalf("seed keyring: %v", err)
				}
			},
			want: "s3cret",
		},
		{
			name: "profiles do not share secrets",
			setup: func(t *testing.T) {
				keyring.MockInit()
				if err := keyring.Set(service, "prod", "s3cret"); err != nil {
					t.Fatalf("seed keyring: %v", err)
				}
			},
			profile: "dev",
		},
		{
			name:    "not found is not an error",
			setup:   func(*testing.T) { keyring.MockInit() },
			profile: "prod",
		},
		{
			name:    "unsupported platform is not an error",
			setup:   func(*testing.T) { keyring.MockInitWithError(keyring.ErrUnsupportedPlatform) },
			profile: "prod",
		},
		{
			name:    "other keychain errors are returned",
			setup:   func(*testing.T) { keyring.MockInitWithError(errLocked) },
			profile: "prod",
			wantErr: errLocked,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup(t)

			got, err := Get(tt.profile)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Get() error = %v, want %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("Get() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSet(t *testing.T) {
	tests := []struct {
		name    string
		mockErr error
		profile string
		account string
		wantErr error
	}{
		{name: "named profile", profile: "prod", account: "prod"},
		{name: "empty profile uses default account", account: defaultProfile},
		{name: "keychain error is returned", mockErr: errLocked, profile: "prod", wantErr: errLocked},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.mockErr != nil {
				keyring.MockInitWithError(tt.mockErr)
			} else {
				keyring.MockInit()
			}

			err := Set(tt.profile, "s3cret")
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Set() error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr != nil {
				return
			}
			got, err := keyring.Get(service, tt.account)
			if err != nil || got != "s3cret" {
				t.Errorf("keyring.Get(%q) = %q, %v; want s3cret, nil", tt.account, got, err)
			}
		})
	}
}
