// Package dpdpguardprocessor is an OpenTelemetry Collector processor that removes
// Indian personal identifiers (Aadhaar, PAN, UPI IDs, mobile numbers and more) from
// logs, traces and metrics before they leave the cluster.
package dpdpguardprocessor

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"
)

var typeStr = component.MustNewType("dpdpguard")

// NewFactory returns the processor factory.
func NewFactory() processor.Factory {
	return processor.NewFactory(typeStr, createDefaultConfig,
		processor.WithLogs(createLogs, component.StabilityLevelDevelopment),
		processor.WithTraces(createTraces, component.StabilityLevelDevelopment),
		processor.WithMetrics(createMetrics, component.StabilityLevelDevelopment))
}

func createDefaultConfig() component.Config {
	return &Config{Mode: "mask", BareMobile: true, ResourceAttributes: true, SummaryAttribute: "dpdp.redacted"}
}

var caps = processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true})

func createLogs(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	p := newGuard(cfg.(*Config), set)
	return processorhelper.NewLogs(ctx, set, cfg, next, p.processLogs, caps)
}

func createTraces(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Traces) (processor.Traces, error) {
	p := newGuard(cfg.(*Config), set)
	return processorhelper.NewTraces(ctx, set, cfg, next, p.processTraces, caps)
}

func createMetrics(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Metrics) (processor.Metrics, error) {
	p := newGuard(cfg.(*Config), set)
	return processorhelper.NewMetrics(ctx, set, cfg, next, p.processMetrics, caps)
}
