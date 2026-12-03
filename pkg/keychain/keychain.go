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

// Package keychain stores Falcon API client secrets in the OS secret store
// (macOS Keychain, Windows Credential Manager, or the Linux Secret Service).
//
// Secrets are saved under the service name "falcon-cli" with the profile name
// as the account, so each profile has its own entry. Tests can replace the
// backing store with keyring.MockInit or keyring.MockInitWithError.
package keychain

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

// service is the name the secrets are filed under in the OS secret store.
const service = "falcon-cli"

// defaultProfile is the account used when no profile name is given. It matches
// the default value of the --profile flag.
const defaultProfile = "default"

// Get returns the client secret stored for profile. It returns an empty string
// and a nil error when no secret is stored, or when the platform has no secret
// store. Any other failure, such as a locked keychain or an unreachable Secret
// Service, is returned as an error.
func Get(profile string) (string, error) {
	secret, err := keyring.Get(service, account(profile))
	switch {
	case err == nil:
		return secret, nil
	case errors.Is(err, keyring.ErrNotFound), errors.Is(err, keyring.ErrUnsupportedPlatform):
		return "", nil
	default:
		return "", fmt.Errorf("reading the client secret for profile %q from the OS keychain: %w", account(profile), err)
	}
}

// Set stores the client secret for profile, replacing any existing entry.
func Set(profile, secret string) error {
	if err := keyring.Set(service, account(profile), secret); err != nil {
		return fmt.Errorf("saving the client secret for profile %q to the OS keychain: %w", account(profile), err)
	}
	return nil
}

func account(profile string) string {
	if profile == "" {
		return defaultProfile
	}
	return profile
}
