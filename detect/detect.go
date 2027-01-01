// Package detect finds Indian personal identifiers in free text, with checksum
// validation where the identifier has one, so that ordinary numbers are left alone.
package detect

import (
	"regexp"
	"sort"
	"strings"
)

// Kind names an identifier type.
type Kind string

const (
	Aadhaar Kind = "aadhaar"
	VID     Kind = "aadhaar_vid"
	PAN     Kind = "pan"
	GSTIN   Kind = "gstin"
	UPI     Kind = "upi"
	Mobile  Kind = "mobile"
	Card    Kind = "card"
	Email   Kind = "email"
	Account Kind = "bank_account"
	VoterID Kind = "voter_id"
)

// AllKinds lists every detector in the order they are tried.
// Account numbers (found only next to words like "a/c") go first, then longer numbers,
// so that part of a card number is never read as an Aadhaar number.
var AllKinds = []Kind{Account, Card, VID, Aadhaar, GSTIN, PAN, Email, UPI, Mobile, VoterID}

// Match is one identifier found in a string. Start and End are byte offsets.
type Match struct {
	Kind       Kind
	Start, End int
	Value      string
}

var (
	reEmail = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+`)
	// UPI ID: name@handle, where the handle has no dot.
	reUPI     = regexp.MustCompile(`[A-Za-z0-9.\-_]{2,256}@[A-Za-z]{2,64}`)
	reAccount = regexp.MustCompile(`(?i)(a/c|acct|account|acc)(\s*(no|number|num)\.?)?\s*[:#=]?\s*([0-9]{9,18})`)
)

// UPIHandles are the bank and app handles seen after the @ in UPI IDs. A name@handle
// string is reported as a UPI ID only when its handle is listed here, so that
// user@localhost and similar strings are not masked.
var UPIHandles = map[string]bool{}

func init() {
	for _, h := range strings.Fields(`okaxis oksbi okhdfcbank okicici ybl ibl axl paytm pthdfc ptaxis ptsbi ptyes upi apl yapl
		icici sbi hdfcbank axisbank kotak kmbl fbl federal idfcbank idfcfirst indus yesbank yesbankltd ikwik freecharge
		jupiteraxis airtel airtelpaymentsbank jio barodampay pnb unionbankofindia unionbank boi cnrb canarabank
		indianbank iob ubi centralbank mahb dbs hsbc sc citi aubank rbl equitas superyes slc waaxis wahdfcbank
		waicici wasbi amazonpay naviaxis niyoicici abfspay timecosmos mbk ezeepay postbank okpayaxis`) {
		UPIHandles[h] = true
	}
}

// Options switch off detectors that are too broad for some log streams.
type Options struct {
	Disabled map[Kind]bool
	// BareMobile also matches 10-digit mobile numbers without a +91 or 0 prefix.
	BareMobile bool
	// IgnoreKeys names fields whose values are never personal data here, such as
	// courier AWB numbers or order IDs, which can pass an Aadhaar checksum by chance.
	// A match is skipped when the text just before it is one of these keys
	// followed by "=", ":" or a space, as in awb=... or "order_id": "...".
	IgnoreKeys []string
}

// ignored reports whether the match at start follows one of opt.IgnoreKeys.
func ignored(s string, start int, keys []string) bool {
	if len(keys) == 0 {
		return false
	}
	i := start
	for i > 0 && strings.IndexByte(" =:\"'", s[i-1]) >= 0 {
		i--
	}
	if i == start {
		return false
	}
	j := i
	for j > 0 && (isWordish(s[j-1]) || s[j-1] == '.' || s[j-1] == '-') {
		j--
	}
	key := strings.ToLower(s[j:i])
	for _, k := range keys {
		if key == strings.ToLower(k) {
			return true
		}
	}
	return false
}

// DefaultOptions matches bare mobile numbers and leaves every detector on.
func DefaultOptions() Options { return Options{BareMobile: true} }

func digitsOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isDigit(b byte) bool   { return b >= '0' && b <= '9' }
func isAlnum(b byte) bool   { return isDigit(b) || (b|0x20 >= 'a' && b|0x20 <= 'z') }
func isWordish(b byte) bool { return isAlnum(b) || b == '_' }

// bounded reports whether s[start:end] is not glued to more digits or letters.
// For numbers it also rejects a match that is one group of a longer grouped number,
// such as the first 12 digits of "4111 1111 1111 1111".
func bounded(s string, start, end int, word bool) bool {
	// Letters count as glue too, so digits inside hex IDs like trace IDs are left alone.
	test := isWordish
	if !word && start > 0 && s[start-1] == '+' {
		return false // "+91..." is a phone number, not the start of another number
	}
	if start > 0 && test(s[start-1]) {
		return false
	}
	if end < len(s) && test(s[end]) {
		return false
	}
	if !word {
		if start > 1 && (s[start-1] == ' ' || s[start-1] == '-') && isDigit(s[start-2]) && groupedBefore(s, start-1) {
			return false
		}
		if end+1 < len(s) && (s[end] == ' ' || s[end] == '-') && isDigit(s[end+1]) && groupedAfter(s, end+1) {
			return false
		}
	}
	return true
}

// groupedBefore reports whether the digits ending at s[i-1] form a 4-digit group.
func groupedBefore(s string, i int) bool {
	n := 0
	for j := i - 1; j >= 0 && isDigit(s[j]); j-- {
		n++
	}
	return n == 4
}

// groupedAfter reports whether the digits starting at s[i] form a group of 1 to 7 digits.
func groupedAfter(s string, i int) bool {
	n := 0
	for j := i; j < len(s) && isDigit(s[j]); j++ {
		n++
	}
	return n >= 1 && n <= 7
}

// Find returns the non-overlapping identifiers in s, earliest first.
func Find(s string, opt Options) []Match {
	var out []Match
	taken := func(a, b int) bool {
		for _, m := range out {
			if a < m.End && b > m.Start {
				return true
			}
		}
		return false
	}
	add := func(k Kind, a, b int) {
		if !taken(a, b) && !ignored(s, a, opt.IgnoreKeys) {
			out = append(out, Match{Kind: k, Start: a, End: b, Value: s[a:b]})
		}
	}
	on := func(k Kind) bool { return !opt.Disabled[k] }

	var runs []run
	var toks [][2]int
	hasAt := strings.IndexByte(s, '@') >= 0
	for _, k := range AllKinds {
		if !on(k) {
			continue
		}
		switch k {
		case Card, VID, Aadhaar, Mobile:
			if runs == nil {
				runs = numberRuns(s)
			}
			for _, r := range runs {
				if a, b, ok := numberMatch(s, r, k, opt); ok {
					add(k, a, b)
				}
			}
		case GSTIN, PAN, VoterID:
			if toks == nil {
				toks = tokens(s)
			}
			for _, t := range toks {
				v := s[t[0]:t[1]]
				switch {
				case k == PAN && isPAN(v):
					add(PAN, t[0], t[1])
				case k == GSTIN && len(v) == 15 && isDigit(v[0]) && isDigit(v[1]) && isPAN(v[2:12]) &&
					(isDigit(v[12]) && v[12] != '0' || isUpper(v[12])) && v[13] == 'Z' && validState(v[:2]) && GSTINCheckChar(v[:14]) == v[14]:
					add(GSTIN, t[0], t[1])
				case k == VoterID && len(v) == 10 && isUpper(v[0]) && isUpper(v[1]) && isUpper(v[2]) && allDigits(v[3:]):
					add(VoterID, t[0], t[1])
				}
			}
		case Email:
			if !hasAt {
				continue
			}
			for _, ix := range reEmail.FindAllStringIndex(s, -1) {
				add(Email, ix[0], ix[1])
			}
		case UPI:
			if !hasAt {
				continue
			}
			for _, ix := range reUPI.FindAllStringIndex(s, -1) {
				v := s[ix[0]:ix[1]]
				at := strings.LastIndexByte(v, '@')
				handle := strings.ToLower(v[at+1:])
				// A following dot means it is an email domain, not a UPI handle.
				if ix[1] < len(s) && s[ix[1]] == '.' && ix[1]+1 < len(s) && isAlnum(s[ix[1]+1]) {
					continue
				}
				if UPIHandles[handle] && bounded(s, ix[0], ix[1], true) {
					add(UPI, ix[0], ix[1])
				}
			}
		case Account:
			if !mayHaveAccount(s) {
				continue
			}
			for _, m := range reAccount.FindAllStringSubmatchIndex(s, -1) {
				a, b := m[8], m[9]
				if bounded(s, a, b, false) {
					add(Account, a, b)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// consistentSep rejects mixed grouping like "1234 5678-9012".
func consistentSep(v string) bool {
	var sep byte
	for i := 0; i < len(v); i++ {
		if v[i] == ' ' || v[i] == '-' {
			if sep != 0 && v[i] != sep {
				return false
			}
			sep = v[i]
		}
	}
	return true
}

func cardPrefix(d string) bool {
	switch d[0] {
	case '4', '5', '6', '3':
		return true
	case '2':
		return d[1] >= '2' && d[1] <= '7' // Mastercard 2-series
	case '8':
		return d[1] == '1' || d[1] == '2' // RuPay 81/82
	}
	return false
}

// validState checks the GSTIN state code (01-38, plus 97 other territory and 99 centre).
func validState(c string) bool {
	n := int(c[0]-'0')*10 + int(c[1]-'0')
	return (n >= 1 && n <= 38) || n == 97 || n == 99
}

func isUpper(b byte) bool { return b >= 'A' && b <= 'Z' }

func allDigits(v string) bool {
	for i := 0; i < len(v); i++ {
		if !isDigit(v[i]) {
			return false
		}
	}
	return len(v) > 0
}

// isPAN checks the PAN shape: 3 letters, holder-type letter, letter, 4 digits, letter.
func isPAN(v string) bool {
	return len(v) == 10 && isUpper(v[0]) && isUpper(v[1]) && isUpper(v[2]) && strings.IndexByte("PCHFATBLJG", v[3]) >= 0 &&
		isUpper(v[4]) && allDigits(v[5:9]) && isUpper(v[9])
}

// tokens returns the maximal runs of letters, digits and underscores.
func tokens(s string) [][2]int {
	var out [][2]int
	for i := 0; i < len(s); {
		if !isWordish(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isWordish(s[j]) {
			j++
		}
		if j-i >= 10 {
			out = append(out, [2]int{i, j})
		}
		i = j
	}
	return out
}

// run is a number written with optional single spaces or hyphens between digit groups.
type run struct {
	start, end int
	groups     []int
	sep        byte // 0 if none, else the one separator used
	mixed      bool
}

// numberRuns finds digit runs that are not glued to letters or digits.
func numberRuns(s string) []run {
	var out []run
	for i := 0; i < len(s); {
		if !isDigit(s[i]) || (i > 0 && isWordish(s[i-1])) {
			i++
			continue
		}
		r := run{start: i}
		j, g := i, 0
		for j < len(s) {
			if isDigit(s[j]) {
				g++
				j++
				continue
			}
			if (s[j] == ' ' || s[j] == '-') && g > 0 && j+1 < len(s) && isDigit(s[j+1]) {
				if r.sep != 0 && r.sep != s[j] {
					r.mixed = true
				}
				r.sep = s[j]
				r.groups = append(r.groups, g)
				g = 0
				j++
				continue
			}
			break
		}
		r.groups = append(r.groups, g)
		r.end = j
		if j < len(s) && isWordish(s[j]) {
			// glued to letters, e.g. hex IDs: skip the whole word
			for j < len(s) && isWordish(s[j]) {
				j++
			}
			i = j
			continue
		}
		out = append(out, r)
		i = j
	}
	return out
}

func sameGroups(g []int, want ...int) bool {
	if len(g) != len(want) {
		return false
	}
	for i := range g {
		if g[i] != want[i] {
			return false
		}
	}
	return true
}

func sumInts(g []int) int {
	n := 0
	for _, v := range g {
		n += v
	}
	return n
}

// numberMatch checks one digit run against one numeric identifier kind.
func numberMatch(s string, r run, k Kind, opt Options) (int, int, bool) {
	if r.mixed {
		return 0, 0, false
	}
	d := digitsOnly(s[r.start:r.end])
	plus := r.start > 0 && s[r.start-1] == '+'
	switch k {
	case Card:
		n := sumInts(r.groups)
		shape := len(r.groups) == 1 || (len(r.groups) == 4 && r.groups[0] == 4 && r.groups[1] == 4 && r.groups[2] == 4 && r.groups[3] <= 7)
		if !plus && shape && n >= 13 && n <= 19 && cardPrefix(d) && LuhnValid(d) {
			return r.start, r.end, true
		}
	case VID:
		if !plus && (sameGroups(r.groups, 16) || sameGroups(r.groups, 4, 4, 4, 4)) && VerhoeffValid(d) && !LuhnValid(d) {
			return r.start, r.end, true
		}
	case Aadhaar:
		if !plus && (sameGroups(r.groups, 12) || sameGroups(r.groups, 4, 4, 4)) && d[0] >= '2' && VerhoeffValid(d) {
			return r.start, r.end, true
		}
	case Mobile:
		// +91 98765 43210, +91-9876543210, +919876543210
		if plus && strings.HasPrefix(d, "91") && len(d) == 12 && d[2] >= '6' {
			g := r.groups
			if sameGroups(g, 12) || sameGroups(g, 2, 10) || sameGroups(g, 2, 5, 5) {
				return r.start - 1, r.end, true
			}
			return 0, 0, false
		}
		if plus {
			return 0, 0, false
		}
		// 09876543210
		if len(d) == 11 && d[0] == '0' && d[1] >= '6' && (sameGroups(r.groups, 11) || sameGroups(r.groups, 6, 5)) {
			return r.start, r.end, true
		}
		if opt.BareMobile && len(d) == 10 && d[0] >= '6' && (sameGroups(r.groups, 10) || sameGroups(r.groups, 5, 5)) {
			return r.start, r.end, true
		}
	}
	return 0, 0, false
}

// mayHaveAccount is a cheap check before the account-number pattern runs.
func mayHaveAccount(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		c := s[i] | 0x20
		if c == 'a' && (s[i+1]|0x20 == 'c' || s[i+1] == '/') {
			return true
		}
	}
	return false
}
