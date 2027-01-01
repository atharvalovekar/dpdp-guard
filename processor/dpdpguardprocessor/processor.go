package dpdpguardprocessor

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
	"go.uber.org/zap"

	"github.com/atharvalovekar/dpdp-guard/detect"
	"github.com/atharvalovekar/dpdp-guard/redact"
)

type guard struct {
	cfg    *Config
	r      *redact.Redactor
	ignore map[string]bool
	log    *zap.Logger
}

func newGuard(cfg *Config, set processor.Settings) *guard {
	ig := map[string]bool{}
	for _, k := range cfg.IgnoreKeys {
		ig[strings.ToLower(k)] = true
	}
	return &guard{cfg: cfg, r: cfg.redactor(), ignore: ig, log: set.Logger}
}

type counts map[detect.Kind]int

func (c counts) add(o map[detect.Kind]int) {
	for k, v := range o {
		c[k] += v
	}
}

func (c counts) String() string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + ":" + strconv.Itoa(c[detect.Kind(k)])
	}
	return strings.Join(parts, ",")
}

func (g *guard) str(s string, c counts) string {
	res := g.r.Redact(s)
	if res.Counts != nil {
		c.add(res.Counts)
	}
	return res.Text
}

func (g *guard) value(v pcommon.Value, c counts) {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		if out := g.str(v.Str(), c); out != v.Str() {
			v.SetStr(out)
		}
	case pcommon.ValueTypeMap:
		g.attrs(v.Map(), c)
	case pcommon.ValueTypeSlice:
		sl := v.Slice()
		for i := 0; i < sl.Len(); i++ {
			g.value(sl.At(i), c)
		}
	}
}

func (g *guard) attrs(m pcommon.Map, c counts) {
	m.Range(func(k string, v pcommon.Value) bool {
		if k == g.cfg.SummaryAttribute || g.ignore[strings.ToLower(k)] {
			return true
		}
		g.value(v, c)
		return true
	})
}

func (g *guard) mark(m pcommon.Map, c counts) {
	if len(c) > 0 && g.cfg.SummaryAttribute != "" {
		m.PutStr(g.cfg.SummaryAttribute, c.String())
	}
}

func (g *guard) resource(r pcommon.Resource) {
	if g.cfg.ResourceAttributes {
		g.attrs(r.Attributes(), counts{})
	}
}

func (g *guard) processLogs(_ context.Context, ld plog.Logs) (plog.Logs, error) {
	total := counts{}
	for i := 0; i < ld.ResourceLogs().Len(); i++ {
		rl := ld.ResourceLogs().At(i)
		g.resource(rl.Resource())
		for j := 0; j < rl.ScopeLogs().Len(); j++ {
			lrs := rl.ScopeLogs().At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				c := counts{}
				g.value(lr.Body(), c)
				g.attrs(lr.Attributes(), c)
				g.mark(lr.Attributes(), c)
				total.add(c)
			}
		}
	}
	g.debug("logs", total)
	return ld, nil
}

func (g *guard) processTraces(_ context.Context, td ptrace.Traces) (ptrace.Traces, error) {
	total := counts{}
	for i := 0; i < td.ResourceSpans().Len(); i++ {
		rs := td.ResourceSpans().At(i)
		g.resource(rs.Resource())
		for j := 0; j < rs.ScopeSpans().Len(); j++ {
			spans := rs.ScopeSpans().At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				sp := spans.At(k)
				c := counts{}
				if out := g.str(sp.Name(), c); out != sp.Name() {
					sp.SetName(out)
				}
				if msg := sp.Status().Message(); msg != "" {
					sp.Status().SetMessage(g.str(msg, c))
				}
				g.attrs(sp.Attributes(), c)
				for e := 0; e < sp.Events().Len(); e++ {
					ev := sp.Events().At(e)
					ev.SetName(g.str(ev.Name(), c))
					g.attrs(ev.Attributes(), c)
				}
				for l := 0; l < sp.Links().Len(); l++ {
					g.attrs(sp.Links().At(l).Attributes(), c)
				}
				g.mark(sp.Attributes(), c)
				total.add(c)
			}
		}
	}
	g.debug("traces", total)
	return td, nil
}

func (g *guard) processMetrics(_ context.Context, md pmetric.Metrics) (pmetric.Metrics, error) {
	total := counts{}
	for i := 0; i < md.ResourceMetrics().Len(); i++ {
		rm := md.ResourceMetrics().At(i)
		g.resource(rm.Resource())
		for j := 0; j < rm.ScopeMetrics().Len(); j++ {
			ms := rm.ScopeMetrics().At(j).Metrics()
			for k := 0; k < ms.Len(); k++ {
				m := ms.At(k)
				switch m.Type() {
				case pmetric.MetricTypeGauge:
					dps := m.Gauge().DataPoints()
					for d := 0; d < dps.Len(); d++ {
						g.attrs(dps.At(d).Attributes(), total)
					}
				case pmetric.MetricTypeSum:
					dps := m.Sum().DataPoints()
					for d := 0; d < dps.Len(); d++ {
						g.attrs(dps.At(d).Attributes(), total)
					}
				case pmetric.MetricTypeHistogram:
					dps := m.Histogram().DataPoints()
					for d := 0; d < dps.Len(); d++ {
						g.attrs(dps.At(d).Attributes(), total)
					}
				case pmetric.MetricTypeExponentialHistogram:
					dps := m.ExponentialHistogram().DataPoints()
					for d := 0; d < dps.Len(); d++ {
						g.attrs(dps.At(d).Attributes(), total)
					}
				case pmetric.MetricTypeSummary:
					dps := m.Summary().DataPoints()
					for d := 0; d < dps.Len(); d++ {
						g.attrs(dps.At(d).Attributes(), total)
					}
				}
			}
		}
	}
	g.debug("metrics", total)
	return md, nil
}

func (g *guard) debug(signal string, c counts) {
	if len(c) > 0 && g.log != nil {
		g.log.Debug("redacted identifiers", zap.String("signal", signal), zap.String("counts", c.String()))
	}
}
