package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/selfhostde"
)

const (
	providerType = "selfhostde-dns"
	accessType   = "selfhostde-dns"
)

type accessConfig struct {
	Username       setting `json:"username"`
	Password       setting `json:"password"`
	RecordsMapping setting `json:"recordsMapping"`
}

func (c accessConfig) validate() error {
	if c.Username == "" {
		return fmt.Errorf("DNS access config requires %s", "username")
	}
	if c.Password == "" {
		return fmt.Errorf("DNS access config requires %s", "password")
	}
	if c.RecordsMapping == "" {
		return fmt.Errorf("DNS access config requires %s", "recordsMapping")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"SELFHOSTDE_USERNAME":        string(access.Username),
		"SELFHOSTDE_PASSWORD":        string(access.Password),
		"SELFHOSTDE_RECORDS_MAPPING": string(access.RecordsMapping),
		"SELFHOSTDE_HTTP_TIMEOUT":    string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["SELFHOSTDE_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
