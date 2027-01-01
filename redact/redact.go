// Package redact replaces the identifiers found by package detect.
package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/atharvalovekar/dpdp-guard/detect"
)

// Mode says what replaces an identifier.
type Mode string

const (
	// Mask keeps the last 4 characters, as UIDAI's masked Aadhaar does: XXXX XXXX 1234.
	Mask Mode = "mask"
	// Hash swaps the value for a keyed token, so the same person can still be
	// followed across log lines without the value being readable: <pan:9f2c61d0a4b7>.
	Hash Mode = "hash"
	// Label swaps the value for its type: <aadhaar>.
	Label Mode = "label"
)

// Redactor applies one mode to every identifier in a string.
type Redactor struct {
	Mode    Mode
	Key     []byte
	Options detect.Options
}

// Result reports what Redact changed.
type Result struct {
	Text   string
	Counts map[detect.Kind]int
}

// Redact returns s with every identifier replaced.
func (r *Redactor) Redact(s string) Result {
	ms := detect.Find(s, r.Options)
	if len(ms) == 0 {
		return Result{Text: s}
	}
	var b strings.Builder
	counts := map[detect.Kind]int{}
	last := 0
	for _, m := range ms {
		b.WriteString(s[last:m.Start])
		b.WriteString(r.replace(m))
		counts[m.Kind]++
		last = m.End
	}
	b.WriteString(s[last:])
	return Result{Text: b.String(), Counts: counts}
}

// Replace returns what Redact puts in place of one match, for callers that
// want to show each replacement next to the value it hides.
func (r *Redactor) Replace(m detect.Match) string { return r.replace(m) }

func (r *Redactor) replace(m detect.Match) string {
	switch r.Mode {
	case Hash:
		mac := hmac.New(sha256.New, r.Key)
		mac.Write([]byte(string(m.Kind) + ":" + normalise(m.Value)))
		return "<" + string(m.Kind) + ":" + hex.EncodeToString(mac.Sum(nil))[:12] + ">"
	case Label:
		return "<" + string(m.Kind) + ">"
	default:
		return maskValue(m)
	}
}

// normalise drops separators and case so "2345 6789 0123" and "234567890123" get one token.
func normalise(v string) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(v) {
		if c != ' ' && c != '-' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func maskValue(m detect.Match) string {
	v := m.Value
	switch m.Kind {
	case detect.Email:
		at := strings.LastIndexByte(v, '@')
		return v[:1] + strings.Repeat("*", max(at-1, 1)) + v[at:]
	case detect.UPI:
		at := strings.LastIndexByte(v, '@')
		return strings.Repeat("X", at) + v[at:]
	case detect.Mobile:
		// The +91 country code is not personal; keep it readable.
		if strings.HasPrefix(v, "+91") {
			return "+91" + maskValue(detect.Match{Kind: detect.Account, Value: v[3:]})
		}
	}
	// Keep separators and the last 4 letters or digits; X out the rest.
	keep, total := 4, 0
	for i := 0; i < len(v); i++ {
		if v[i] != ' ' && v[i] != '-' && v[i] != '+' {
			total++
		}
	}
	out := []byte(v)
	seen := 0
	for i := 0; i < len(out); i++ {
		c := out[i]
		if c == ' ' || c == '-' || c == '+' {
			continue
		}
		seen++
		if seen <= total-keep {
			out[i] = 'X'
		}
	}
	return string(out)
}
