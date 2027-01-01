package dpdpguardprocessor

import (
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/atharvalovekar/dpdp-guard/detect"
	"github.com/atharvalovekar/dpdp-guard/synth"
)

func aadhaar() string { return "2345 6789 012" + string(detect.VerhoeffDigit("23456789012")) }

func TestConfigValidate(t *testing.T) {
	c := createDefaultConfig().(*Config)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Mode = "hash"
	if c.Validate() == nil {
		t.Fatal("hash mode without a key should fail")
	}
	c.HashKey = "0123456789abcdef"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Disabled = []string{"nope"}
	if c.Validate() == nil {
		t.Fatal("unknown detector should fail")
	}
}

func TestLogs(t *testing.T) {
	sink := new(consumertest.LogsSink)
	cfg := createDefaultConfig().(*Config)
	cfg.IgnoreKeys = []string{"awb"}
	p, err := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(typeStr), cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "kyc")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr("kyc done for aadhaar " + aadhaar() + " vpa ravi12@okaxis")
	lr.Attributes().PutStr("user.pan", "ABCPE1234F")
	lr.Attributes().PutStr("awb", "959101229221")
	nested := lr.Attributes().PutEmptyMap("customer")
	nested.PutStr("phone", "+91 98765 43210")
	if err := p.ConsumeLogs(context.Background(), ld); err != nil {
		t.Fatal(err)
	}
	out := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	body := out.Body().Str()
	if strings.Contains(body, aadhaar()) || !strings.Contains(body, "XXXX XXXX") || !strings.Contains(body, "XXXXXX@okaxis") {
		t.Fatalf("body not redacted: %q", body)
	}
	a := out.Attributes()
	if v, _ := a.Get("user.pan"); v.Str() != "XXXXXX234F" {
		t.Fatalf("pan attribute: %q", v.Str())
	}
	if v, _ := a.Get("awb"); v.Str() != "959101229221" {
		t.Fatalf("ignored key changed: %q", v.Str())
	}
	c, _ := a.Get("customer")
	if v, _ := c.Map().Get("phone"); v.Str() != "+91 XXXXX X3210" {
		t.Fatalf("nested phone: %q", v.Str())
	}
	if v, _ := a.Get("dpdp.redacted"); v.Str() != "aadhaar:1,mobile:1,pan:1,upi:1" {
		t.Fatalf("summary: %q", v.Str())
	}
}

func TestTracesHash(t *testing.T) {
	sink := new(consumertest.TracesSink)
	cfg := createDefaultConfig().(*Config)
	cfg.Mode, cfg.HashKey = "hash", "test-key-not-a-secret"
	p, err := NewFactory().CreateTraces(context.Background(), processortest.NewNopSettings(typeStr), cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	td := ptrace.NewTraces()
	sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName("GET /users/9876543210")
	sp.Attributes().PutStr("http.url", "/pay?vpa=neha01@ybl")
	sp.Events().AppendEmpty().Attributes().PutStr("card", "4111 1111 1111 1111")
	if err := p.ConsumeTraces(context.Background(), td); err != nil {
		t.Fatal(err)
	}
	got := sink.AllTraces()[0].ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	if !strings.HasPrefix(got.Name(), "GET /users/<mobile:") {
		t.Fatalf("span name: %q", got.Name())
	}
	u, _ := got.Attributes().Get("http.url")
	if !strings.Contains(u.Str(), "vpa=<upi:") {
		t.Fatalf("url: %q", u.Str())
	}
	ev, _ := got.Events().At(0).Attributes().Get("card")
	if !strings.HasPrefix(ev.Str(), "<card:") {
		t.Fatalf("event card: %q", ev.Str())
	}
}

func TestMetricLabels(t *testing.T) {
	sink := new(consumertest.MetricsSink)
	p, err := NewFactory().CreateMetrics(context.Background(), processortest.NewNopSettings(typeStr), createDefaultConfig(), sink)
	if err != nil {
		t.Fatal(err)
	}
	md := pmetric.NewMetrics()
	m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	m.SetName("login.failures")
	m.SetEmptySum().DataPoints().AppendEmpty().Attributes().PutStr("user", "neha007@example.com")
	if err := p.ConsumeMetrics(context.Background(), md); err != nil {
		t.Fatal(err)
	}
	dp := sink.AllMetrics()[0].ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Sum().DataPoints().At(0)
	if v, _ := dp.Attributes().Get("user"); v.Str() != "n******@example.com" {
		t.Fatalf("metric label: %q", v.Str())
	}
}

// BenchmarkLogs pushes batches of 1,000 synthetic log records through the processor.
func BenchmarkLogs(b *testing.B) {
	g := synth.New(7)
	texts := make([]string, 1000)
	for i := range texts {
		texts[i] = g.LogLine().Text
	}
	p, _ := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(typeStr), createDefaultConfig(), consumertest.NewNop())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		ld := plog.NewLogs()
		lrs := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
		for _, t := range texts {
			lrs.AppendEmpty().Body().SetStr(t)
		}
		b.StartTimer()
		_ = p.ConsumeLogs(context.Background(), ld)
	}
	b.ReportMetric(float64(len(texts)*b.N)/b.Elapsed().Seconds(), "records/s")
}
