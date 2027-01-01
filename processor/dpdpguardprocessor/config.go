package dpdpguardprocessor

import (
	"errors"
	"fmt"

	"github.com/atharvalovekar/dpdp-guard/detect"
	"github.com/atharvalovekar/dpdp-guard/redact"
)

// Config sets how the processor replaces identifiers.
type Config struct {
	// Mode is mask (keep last 4), hash (keyed token) or label (type name only).
	Mode string `mapstructure:"mode"`
	// HashKey is the secret for hash mode. Set it from the environment:
	// hash_key: ${env:DPDP_HASH_KEY}. At least 16 bytes.
	HashKey string `mapstructure:"hash_key"`
	// Disabled lists detectors to switch off, by name: aadhaar, aadhaar_vid, pan,
	// gstin, upi, mobile, card, email, bank_account, voter_id.
	Disabled []string `mapstructure:"disabled"`
	// BareMobile also masks 10-digit mobile numbers written without +91 or 0.
	BareMobile bool `mapstructure:"bare_mobile"`
	// IgnoreKeys are attribute names, and key= names inside text, whose values are
	// left alone, such as awb or order_id.
	IgnoreKeys []string `mapstructure:"ignore_keys"`
	// ResourceAttributes also redacts resource attributes (host, service and so on).
	ResourceAttributes bool `mapstructure:"resource_attributes"`
	// SummaryAttribute, when set, is added to each changed record or span with counts
	// such as "aadhaar:1,pan:2", so teams can see what was removed without the values.
	SummaryAttribute string `mapstructure:"summary_attribute"`
}

func (c *Config) Validate() error {
	switch redact.Mode(c.Mode) {
	case redact.Mask, redact.Label:
	case redact.Hash:
		if len(c.HashKey) < 16 {
			return errors.New("hash mode needs hash_key of at least 16 bytes")
		}
	default:
		return fmt.Errorf("mode must be mask, hash or label, not %q", c.Mode)
	}
	known := map[string]bool{}
	for _, k := range detect.AllKinds {
		known[string(k)] = true
	}
	for _, d := range c.Disabled {
		if !known[d] {
			return fmt.Errorf("unknown detector %q in disabled", d)
		}
	}
	return nil
}

func (c *Config) redactor() *redact.Redactor {
	opt := detect.DefaultOptions()
	opt.BareMobile = c.BareMobile
	opt.IgnoreKeys = c.IgnoreKeys
	opt.Disabled = map[detect.Kind]bool{}
	for _, d := range c.Disabled {
		opt.Disabled[detect.Kind(d)] = true
	}
	return &redact.Redactor{Mode: redact.Mode(c.Mode), Key: []byte(c.HashKey), Options: opt}
}
