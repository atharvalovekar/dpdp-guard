//go:build js && wasm

// Command playground is the detector and redactor compiled to WebAssembly for the
// browser demo in site/. It runs the same code as the Collector processor; nothing
// typed into the page leaves the browser.
package main

import (
	"encoding/json"
	"strings"
	"syscall/js"

	"github.com/atharvalovekar/dpdp-guard/detect"
	"github.com/atharvalovekar/dpdp-guard/redact"
	"github.com/atharvalovekar/dpdp-guard/synth"
)

type segment struct {
	Text string `json:"t"`
	Kind string `json:"k,omitempty"`
	Orig string `json:"o,omitempty"`
}

type result struct {
	Segments []segment     `json:"segments"`
	Output   string         `json:"output"`
	Counts   map[string]int `json:"counts"`
}

func split(csv string) []string {
	var out []string
	for _, f := range strings.Split(csv, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// run(text, mode, key, disabledKinds, ignoreKeys, bareMobile) -> JSON result.
func run(_ js.Value, a []js.Value) any {
	text, mode, key := a[0].String(), a[1].String(), a[2].String()
	opt := detect.DefaultOptions()
	opt.Disabled = map[detect.Kind]bool{}
	for _, k := range split(a[3].String()) {
		opt.Disabled[detect.Kind(k)] = true
	}
	opt.IgnoreKeys = split(a[4].String())
	opt.BareMobile = a[5].Bool()
	r := &redact.Redactor{Mode: redact.Mode(mode), Key: []byte(key), Options: opt}

	res := result{Counts: map[string]int{}}
	var out strings.Builder
	last := 0
	for _, m := range detect.Find(text, opt) {
		if m.Start > last {
			res.Segments = append(res.Segments, segment{Text: text[last:m.Start]})
			out.WriteString(text[last:m.Start])
		}
		rep := r.Replace(m)
		res.Segments = append(res.Segments, segment{Text: rep, Kind: string(m.Kind), Orig: m.Value})
		out.WriteString(rep)
		res.Counts[string(m.Kind)]++
		last = m.End
	}
	if last < len(text) {
		res.Segments = append(res.Segments, segment{Text: text[last:]})
		out.WriteString(text[last:])
	}
	res.Output = out.String()
	b, _ := json.Marshal(res)
	return string(b)
}

// sample(seed, lines) -> made-up log lines from the same generator the benchmark uses.
func sample(_ js.Value, a []js.Value) any {
	g := synth.New(int64(a[0].Int()))
	n := a[1].Int()
	lines := make([]string, 0, n)
	for len(lines) < n {
		l := g.LogLine()
		if len(l.Planted) == 0 && len(lines)%3 != 0 {
			continue // keep most sample lines interesting
		}
		lines = append(lines, l.Text)
	}
	return strings.Join(lines, "\n")
}

func main() {
	js.Global().Set("guardRun", js.FuncOf(run))
	js.Global().Set("guardSample", js.FuncOf(sample))
	js.Global().Set("guardKinds", strings.Join(func() []string {
		var s []string
		for _, k := range detect.AllKinds {
			s = append(s, string(k))
		}
		return s
	}(), ","))
	select {}
}
