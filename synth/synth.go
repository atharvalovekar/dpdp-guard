// Package synth makes fake identifiers and log lines for tests and the benchmark.
// Every value is generated from a seeded random source; none is a real person's.
package synth

import (
	"fmt"
	"math/rand"
	"strings"

	"github.com/atharvalovekar/dpdp-guard/detect"
)

// Gen wraps a seeded random source.
type Gen struct{ R *rand.Rand }

// New returns a generator with a fixed seed, so every run makes the same data.
func New(seed int64) *Gen { return &Gen{R: rand.New(rand.NewSource(seed))} }

func (g *Gen) digits(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + g.R.Intn(10))
	}
	return string(b)
}

func (g *Gen) letters(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('A' + g.R.Intn(26))
	}
	return string(b)
}

func (g *Gen) group(d string, sizes ...int) string {
	sep := []string{"", " ", "-"}[g.R.Intn(3)]
	var parts []string
	i := 0
	for _, s := range sizes {
		parts = append(parts, d[i:i+s])
		i += s
	}
	return strings.Join(parts, sep)
}

// Aadhaar returns a 12-digit number with a valid Verhoeff check digit.
func (g *Gen) Aadhaar() string {
	d := string(byte('2'+g.R.Intn(8))) + g.digits(10)
	d += string(detect.VerhoeffDigit(d))
	return g.group(d, 4, 4, 4)
}

// BadAadhaar returns a 12-digit number starting 2-9 whose check digit is wrong.
func (g *Gen) BadAadhaar() string {
	d := string(byte('2'+g.R.Intn(8))) + g.digits(10)
	good := detect.VerhoeffDigit(d)
	bad := byte('0' + (int(good-'0')+1+g.R.Intn(9))%10)
	return d + string(bad)
}

// VID returns a 16-digit Virtual ID with a valid Verhoeff digit that is not also Luhn-valid.
func (g *Gen) VID() string {
	for {
		d := string(byte('2'+g.R.Intn(8))) + g.digits(14)
		d += string(detect.VerhoeffDigit(d))
		if !detect.LuhnValid(d) {
			return g.group(d, 4, 4, 4, 4)
		}
	}
}

// PAN returns a personal PAN-shaped value.
func (g *Gen) PAN() string {
	return g.letters(3) + string("PCHFATBLJG"[g.R.Intn(10)]) + g.letters(1) + g.digits(4) + g.letters(1)
}

// GSTIN returns a GSTIN with a valid state code and check character.
func (g *Gen) GSTIN() string {
	s := fmt.Sprintf("%02d", 1+g.R.Intn(37)) + g.PAN() + string("123456789"[g.R.Intn(9)]) + "Z"
	return s + string(detect.GSTINCheckChar(s))
}

// Card returns a Luhn-valid 16-digit Visa- or Mastercard-style number.
func (g *Gen) Card() string {
	p := []string{"4", "51", "52", "53", "54", "55", "60"}[g.R.Intn(7)]
	d := p + g.digits(15-len(p))
	for c := byte('0'); c <= '9'; c++ {
		if detect.LuhnValid(d + string(c)) {
			return g.group(d+string(c), 4, 4, 4, 4)
		}
	}
	panic("unreachable")
}

var names = []string{"ravi", "priya.k", "amit_s", "neha", "rohan99", "sneha.p", "vikram", "anjali", "karan.m", "pooja"}
var handles = []string{"okaxis", "oksbi", "okhdfcbank", "ybl", "paytm", "ibl", "axl", "upi"}

// UPI returns a UPI ID on a known handle.
func (g *Gen) UPI() string {
	return names[g.R.Intn(len(names))] + g.digits(2) + "@" + handles[g.R.Intn(len(handles))]
}

// Mobile returns an Indian mobile number in one of the common written forms.
func (g *Gen) Mobile() string {
	d := string("6789"[g.R.Intn(4)]) + g.digits(9)
	switch g.R.Intn(4) {
	case 0:
		return "+91" + d
	case 1:
		return "+91 " + d[:5] + " " + d[5:]
	case 2:
		return "0" + d
	default:
		return d
	}
}

// Email returns an address on example domains.
func (g *Gen) Email() string {
	return names[g.R.Intn(len(names))] + g.digits(3) + "@" + []string{"example.com", "example.in", "mail.example.org"}[g.R.Intn(3)]
}

// Account returns a bank account number with the words that name it.
func (g *Gen) Account() (prefix, value string) {
	return []string{"a/c ", "account no: ", "acct#", "Account Number "}[g.R.Intn(4)], g.digits(9 + g.R.Intn(10))
}

// Voter returns an EPIC (voter ID) shaped value.
func (g *Gen) Voter() string { return g.letters(3) + g.digits(7) }

// Line is one log line and the identifiers planted in it.
type Line struct {
	Text    string
	Planted map[detect.Kind][]string
}

// Negative values that look like identifiers but are not personal data.
func (g *Gen) noise() string {
	switch g.R.Intn(9) {
	case 0:
		return "order_id=" + g.BadAadhaar()
	case 1:
		return fmt.Sprintf("ts=%d", 1798000000000+g.R.Int63n(1e9))
	case 2:
		return "trace_id=" + fmt.Sprintf("%032x", g.R.Uint64())
	case 3:
		return fmt.Sprintf("amount_paise=%d", g.R.Intn(99999999))
	case 4:
		return "sku=" + g.letters(4) + g.digits(6)
	case 5:
		return "ifsc=" + g.letters(4) + "0" + g.digits(6)
	case 6:
		return "awb=" + g.digits(12)
	case 7:
		return "host=api-" + g.digits(3) + "@internal"
	default:
		return fmt.Sprintf("latency_ms=%d status=%d", g.R.Intn(3000), []int{200, 201, 400, 404, 500}[g.R.Intn(5)])
	}
}

// LogLine builds a realistic log line with 0 to 3 planted identifiers and some noise fields.
func (g *Gen) LogLine() Line {
	l := Line{Planted: map[detect.Kind][]string{}}
	parts := []string{[]string{"INFO", "WARN", "ERROR", "DEBUG"}[g.R.Intn(4)], []string{"kyc.verify", "payout.run", "login", "order.create", "refund.issue"}[g.R.Intn(5)]}
	for i := 0; i < 2+g.R.Intn(3); i++ {
		parts = append(parts, g.noise())
	}
	for i := 0; i < g.R.Intn(4); i++ {
		var k detect.Kind
		var field, v string
		switch g.R.Intn(10) {
		case 0:
			k, field, v = detect.Aadhaar, "aadhaar=", g.Aadhaar()
		case 1:
			k, field, v = detect.PAN, "pan=", g.PAN()
		case 2:
			k, field, v = detect.GSTIN, "gstin=", g.GSTIN()
		case 3:
			k, field, v = detect.UPI, "vpa=", g.UPI()
		case 4:
			k, field, v = detect.Mobile, "phone=", g.Mobile()
		case 5:
			k, field, v = detect.Card, "card=", g.Card()
		case 6:
			k, field, v = detect.Email, "email=", g.Email()
		case 7:
			var p string
			p, v = g.Account()
			k, field = detect.Account, p
		case 8:
			k, field, v = detect.VID, "vid=", g.VID()
		default:
			k, field, v = detect.VoterID, "epic=", g.Voter()
		}
		l.Planted[k] = append(l.Planted[k], v)
		parts = append(parts, field+v)
	}
	g.R.Shuffle(len(parts)-2, func(i, j int) { parts[i+2], parts[j+2] = parts[j+2], parts[i+2] })
	l.Text = strings.Join(parts, " ")
	return l
}
