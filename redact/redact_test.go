package redact

import (
	"strings"
	"testing"

	"github.com/atharvalovekar/dpdp-guard/detect"
)

func aadhaar() string {
	return "2345 6789 012" + string(detect.VerhoeffDigit("23456789012"))
}

func TestMask(t *testing.T) {
	r := &Redactor{Mode: Mask, Options: detect.DefaultOptions()}
	a := aadhaar()
	got := r.Redact("aadhaar=" + a + " pan=ABCPE1234F vpa=ravi12@okaxis mail=neha007@example.com").Text
	want := "aadhaar=XXXX XXXX " + a[len(a)-4:] + " pan=XXXXXX234F vpa=XXXXXX@okaxis mail=n******@example.com"
	if got != want {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
}

func TestHashIsStableAndKeyed(t *testing.T) {
	r1 := &Redactor{Mode: Hash, Key: []byte("k1"), Options: detect.DefaultOptions()}
	r2 := &Redactor{Mode: Hash, Key: []byte("k2"), Options: detect.DefaultOptions()}
	a := aadhaar()
	x := r1.Redact("a=" + a).Text
	y := r1.Redact("a=" + strings.ReplaceAll(a, " ", "")).Text
	z := r2.Redact("a=" + a).Text
	if x != y {
		t.Fatalf("same number, different spacing, different tokens: %q %q", x, y)
	}
	if x == z {
		t.Fatal("different keys gave the same token")
	}
	if !strings.HasPrefix(x, "a=<aadhaar:") || strings.Contains(x, a[len(a)-4:]) {
		t.Fatalf("token leaks or has wrong form: %q", x)
	}
}

func TestLabelAndCounts(t *testing.T) {
	r := &Redactor{Mode: Label, Options: detect.DefaultOptions()}
	res := r.Redact("pan ABCPE1234F and pan ABCPE1234G, ph 9876543210")
	if res.Text != "pan <pan> and pan <pan>, ph <mobile>" {
		t.Fatalf("got %q", res.Text)
	}
	if res.Counts[detect.PAN] != 2 || res.Counts[detect.Mobile] != 1 {
		t.Fatalf("counts %v", res.Counts)
	}
}

func TestNoMatchNoAlloc(t *testing.T) {
	r := &Redactor{Mode: Mask, Options: detect.DefaultOptions()}
	s := "GET /health 200 3ms"
	if res := r.Redact(s); res.Text != s || res.Counts != nil {
		t.Fatalf("clean line changed: %+v", res)
	}
}
