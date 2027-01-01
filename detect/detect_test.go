package detect

import "testing"

func TestVerhoeff(t *testing.T) {
	if VerhoeffDigit("236") != '3' || !VerhoeffValid("2363") || VerhoeffValid("2364") {
		t.Fatal("Verhoeff reference value 236 -> 3 failed")
	}
}

func TestLuhn(t *testing.T) {
	if !LuhnValid("4111111111111111") || LuhnValid("4111111111111112") {
		t.Fatal("Luhn reference test card failed")
	}
}

func kinds(ms []Match) map[Kind]string {
	out := map[Kind]string{}
	for _, m := range ms {
		out[m.Kind] = m.Value
	}
	return out
}

func TestFindEach(t *testing.T) {
	aadhaar := "2345 6789 012" + string(VerhoeffDigit("23456789012"))
	gst := "27ABCPE1234F1Z"
	gst += string(GSTINCheckChar(gst))
	cases := []struct {
		text string
		kind Kind
		want string
	}{
		{"kyc ok aadhaar=" + aadhaar + " status=200", Aadhaar, aadhaar},
		{"pan ABCPE1234F verified", PAN, "ABCPE1234F"},
		{"gstin=" + gst, GSTIN, gst},
		{"paid to ravi12@okaxis ok", UPI, "ravi12@okaxis"},
		{"call +91 98765 43210 now", Mobile, "+91 98765 43210"},
		{"otp sent to 9876543210", Mobile, "9876543210"},
		{"card 4111 1111 1111 1111 declined", Card, "4111 1111 1111 1111"},
		{"mail neha007@example.com", Email, "neha007@example.com"},
		{"refund to a/c 123456789012 ifsc ABCD0123456", Account, "123456789012"},
		{"epic ABC1234567", VoterID, "ABC1234567"},
	}
	for _, c := range cases {
		got := kinds(Find(c.text, DefaultOptions()))
		if got[c.kind] != c.want {
			t.Errorf("%q: want %s=%q, got %v", c.text, c.kind, c.want, got)
		}
	}
}

func TestLeavesLookalikesAlone(t *testing.T) {
	bad := "23456789012" + string('0'+(VerhoeffDigit("23456789012")-'0'+1)%10)
	for _, s := range []string{
		"order_id=" + bad,  // 12 digits, wrong Aadhaar check digit
		"ts=1798123456789", // epoch milliseconds
		"trace_id=4bf92f3577b34da6a3ce929d0e0e4736",
		"ifsc=ABCD0123456",         // branch code, not personal
		"user@localhost login",     // not a UPI handle
		"card 4111 1111 1111 1112", // fails Luhn
		"sku=ABCD123456",           // letters glued to the match
	} {
		if ms := Find(s, DefaultOptions()); len(ms) != 0 {
			t.Errorf("%q: want nothing, got %v", s, ms)
		}
	}
}

func TestCardNotReadAsAadhaar(t *testing.T) {
	ms := Find("card 4111 1111 1111 1111", DefaultOptions())
	if len(ms) != 1 || ms[0].Kind != Card {
		t.Fatalf("want one card match, got %v", ms)
	}
}

func TestEmailNotUPI(t *testing.T) {
	ms := Find("write to ravi@upi.example.com", DefaultOptions())
	if len(ms) != 1 || ms[0].Kind != Email {
		t.Fatalf("want one email match, got %v", ms)
	}
}

func TestBareMobileOff(t *testing.T) {
	o := DefaultOptions()
	o.BareMobile = false
	if ms := Find("id 9876543210", o); len(ms) != 0 {
		t.Fatalf("bare mobile matched with BareMobile off: %v", ms)
	}
	if ms := Find("ph +919876543210", o); len(ms) != 1 {
		t.Fatalf("prefixed mobile missed: %v", ms)
	}
}

func TestDisabled(t *testing.T) {
	o := DefaultOptions()
	o.Disabled = map[Kind]bool{PAN: true}
	if ms := Find("pan ABCPE1234F", o); len(ms) != 0 {
		t.Fatalf("disabled PAN still matched: %v", ms)
	}
}

func FuzzFindNoPanic(f *testing.F) {
	f.Add("aadhaar=2345 6789 0124 pan ABCPE1234F vpa a@ybl +91 98765 43210")
	f.Fuzz(func(t *testing.T, s string) {
		for _, m := range Find(s, DefaultOptions()) {
			if m.Start < 0 || m.End > len(s) || m.Start >= m.End || s[m.Start:m.End] != m.Value {
				t.Fatalf("bad match %v in %q", m, s)
			}
		}
	})
}
