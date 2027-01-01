// Command accuracy measures precision and recall of the detectors on seeded synthetic
// log lines, next to a naive regex baseline, and prints a JSON report.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/atharvalovekar/dpdp-guard/detect"
	"github.com/atharvalovekar/dpdp-guard/synth"
)

type score struct {
	TP, FP, FN        int
	Precision, Recall float64
}

func norm(v string) string {
	return strings.NewReplacer(" ", "", "-", "").Replace(strings.ToUpper(v))
}

// naive is what a quick regex-only filter would do: no checksums, no handle list, no context.
var naive = []struct {
	k  detect.Kind
	re *regexp.Regexp
}{
	{detect.Card, regexp.MustCompile(`\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b`)},
	{detect.Aadhaar, regexp.MustCompile(`\b\d{4}[ -]?\d{4}[ -]?\d{4}\b`)},
	{detect.PAN, regexp.MustCompile(`\b[A-Z]{5}\d{4}[A-Z]\b`)},
	{detect.Email, regexp.MustCompile(`[\w.+-]+@[\w-]+\.[\w.]+`)},
	{detect.UPI, regexp.MustCompile(`[\w.-]+@[A-Za-z]+\b`)},
	{detect.Mobile, regexp.MustCompile(`(\+91[ -]?)?\b\d{5}[ -]?\d{5}\b`)},
}

func naiveFind(s string) []detect.Match {
	var out []detect.Match
	taken := func(a, b int) bool {
		for _, m := range out {
			if a < m.End && b > m.Start {
				return true
			}
		}
		return false
	}
	for _, n := range naive {
		for _, ix := range n.re.FindAllStringIndex(s, -1) {
			if !taken(ix[0], ix[1]) {
				out = append(out, detect.Match{Kind: n.k, Start: ix[0], End: ix[1], Value: s[ix[0]:ix[1]]})
			}
		}
	}
	return out
}

func tally(lines []synth.Line, find func(string) []detect.Match, kinds []detect.Kind) map[detect.Kind]*score {
	sc := map[detect.Kind]*score{}
	for _, k := range kinds {
		sc[k] = &score{}
	}
	for _, l := range lines {
		planted := map[detect.Kind]map[string]int{}
		for k, vs := range l.Planted {
			planted[k] = map[string]int{}
			for _, v := range vs {
				planted[k][norm(v)]++
			}
		}
		for _, m := range find(l.Text) {
			s := sc[m.Kind]
			if s == nil {
				continue
			}
			if planted[m.Kind][norm(m.Value)] > 0 {
				planted[m.Kind][norm(m.Value)]--
				s.TP++
			} else {
				s.FP++
			}
		}
		for k, vs := range planted {
			if sc[k] == nil {
				continue
			}
			for _, n := range vs {
				sc[k].FN += n
			}
		}
	}
	for _, s := range sc {
		if s.TP+s.FP > 0 {
			s.Precision = round(float64(s.TP) / float64(s.TP+s.FP))
		}
		if s.TP+s.FN > 0 {
			s.Recall = round(float64(s.TP) / float64(s.TP+s.FN))
		}
	}
	return sc
}

func round(x float64) float64 { return float64(int(x*10000+0.5)) / 10000 }

func total(sc map[detect.Kind]*score) score {
	var t score
	for _, s := range sc {
		t.TP += s.TP
		t.FP += s.FP
		t.FN += s.FN
	}
	t.Precision = round(float64(t.TP) / float64(t.TP+t.FP))
	t.Recall = round(float64(t.TP) / float64(t.TP+t.FN))
	return t
}

func main() {
	n := flag.Int("lines", 100000, "synthetic log lines")
	seed := flag.Int64("seed", 42, "random seed")
	flag.Parse()
	g := synth.New(*seed)
	lines := make([]synth.Line, *n)
	planted := 0
	for i := range lines {
		lines[i] = g.LogLine()
		for _, vs := range lines[i].Planted {
			planted += len(vs)
		}
	}
	guard := tally(lines, func(s string) []detect.Match { return detect.Find(s, detect.DefaultOptions()) }, detect.AllKinds)
	withIgnore := detect.DefaultOptions()
	withIgnore.IgnoreKeys = []string{"awb", "order_id"}
	guardIgnore := tally(lines, func(s string) []detect.Match { return detect.Find(s, withIgnore) }, detect.AllKinds)
	baseKinds := []detect.Kind{detect.Card, detect.Aadhaar, detect.PAN, detect.Email, detect.UPI, detect.Mobile}
	base := tally(lines, naiveFind, baseKinds)
	shared := map[detect.Kind]*score{}
	for _, k := range baseKinds {
		shared[k] = guard[k]
	}
	report := map[string]any{
		"lines": *n, "seed": *seed, "planted_identifiers": planted,
		"dpdp_guard_by_kind": guard, "dpdp_guard_total": total(guard),
		"with_ignore_keys_awb_order_id": map[string]any{"by_kind": guardIgnore, "total": total(guardIgnore)},
		"naive_regex_by_kind":           base,
		"on_the_six_kinds_both_cover":   map[string]score{"dpdp_guard": total(shared), "naive_regex": total(base)},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
