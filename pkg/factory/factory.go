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
	"os"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/spf13/viper"
)

type Factory struct {
	IOStreams *iostreams.IOStreams

	Config       func() (config.Config, error)
	FalconClient func() (*client.CrowdStrikeAPISpecification, error)
}

func New(appVersion string) *Factory {
	f := &Factory{
		Config: configFunc(),
	}

	f.FalconClient = falconClientFunc(f, appVersion) // Depends on Config
	f.IOStreams = ioStreams()

	return f
}

func configFunc() func() (config.Config, error) {
	return func() (config.Config, error) {
		cfg, err := config.NewConfig()
		if err != nil {
			return cfg, err
		}
		return withKeychainSecret(cfg, viper.GetViper().GetString("profile"))
	}
}

// withKeychainSecret fills in the client secret from the OS keychain when the
// flags, environment and config file did not provide one. The keychain is only
// read when a client ID is set: without one there is nothing to authenticate,
// and skipping the lookup keeps commands that need no credentials working on
// hosts without a usable keychain.
func withKeychainSecret(cfg config.Config, profile string) (config.Config, error) {
	if cfg.ClientSecret != "" || cfg.ClientID == "" {
		return cfg, nil
	}

	secret, err := keychain.Get(profile)
	if err != nil {
		return cfg, err
	}
	cfg.ClientSecret = secret
	return cfg, nil
}

func falconClientFunc(f *Factory, appVersion string) func() (*client.CrowdStrikeAPISpecification, error) {
	return func() (*client.CrowdStrikeAPISpecification, error) {
		cfg, err := f.Config()

		if err != nil {
			return nil, err
		}

		client, err := falcon.NewClient(cfg.APIConfig(appVersion))
		return client, err
	}
}

func ioStreams() *iostreams.IOStreams {
	i := &iostreams.IOStreams{}
	io := i.NewIOStreams()

	// check if env var FALCON_DIABLE_PROMPT is set to true || TRUE
	if strings.EqualFold(os.Getenv("FALCON_DISABLE_PROMPT"), "true") {
		io.SetNeverPrompt(true)
	} else {
		io.SetNeverPrompt(false)
	}

	return io
}
