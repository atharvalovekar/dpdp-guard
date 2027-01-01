# dpdp-guard

An OpenTelemetry Collector processor that removes Indian personal identifiers from logs, traces and metrics before they leave your cluster: Aadhaar numbers and VIDs, PAN, GSTIN, UPI IDs, mobile numbers, card numbers, bank account numbers, voter IDs and email addresses.

## Why

Application logs in India routinely carry Aadhaar numbers from KYC calls, UPI IDs from payment callbacks and phone numbers from OTP flows. Those logs are then shipped to observability vendors, often outside the company.

The Digital Personal Data Protection Rules, 2025 (notified 13 November 2025) ask data fiduciaries for reasonable security safeguards such as masking and obfuscation, and most duties apply about 18 months after notification, around May 2027 ([Legal500 analysis](https://www.legal500.com/firms/237811-saga-legal/c-india/news-and-developments/the-privacy-timer-starts-now-analysing-the-dpdp-rules-and-its-18-month-countdown)). OpenTelemetry's own redaction tooling and Microsoft Presidio are generic and English-first; neither knows the Verhoeff check digit on an Aadhaar number or the list of UPI handles.

dpdp-guard is a drop-in processor for the Collector, so every service behind it is covered without code changes.

This tool helps with one safeguard. It does not by itself make a system compliant with the DPDP Act, and it is not legal advice.

## What it detects

| Type | How it avoids false alarms |
|---|---|
| Aadhaar (12 digits) | First digit 2-9, Verhoeff check digit, 4-4-4 or unbroken grouping |
| Aadhaar VID (16 digits) | Verhoeff check digit and not a valid card number |
| PAN | 10-character shape with a valid holder-type letter (P, C, H, F, A, T, B, L, J, G) |
| GSTIN | Valid state code, embedded PAN shape and the GSTIN check character |
| UPI ID | `name@handle` only when the handle is a known bank or app handle (okaxis, ybl, paytm, ...) |
| Mobile | +91 / 0 prefix or a bare 10-digit number starting 6-9 (bare form can be switched off) |
| Card | 13-19 digits, known network prefix and Luhn check |
| Bank account | 9-18 digits right after words like a/c, acct or account number |
| Voter ID (EPIC) | 3 letters and 7 digits as a whole word |
| Email | Standard address shape |

Numbers glued to letters, such as digits inside hex trace IDs, are left alone. A number that is one group of a longer grouped number is not read as a shorter identifier.

## Modes

- `mask` (default): keeps the last 4 characters, the way UIDAI masks Aadhaar: `XXXX XXXX 1234`, `XXXXXX234F`, `XXXXXX@okaxis`, `+91 XXXXX X3210`.
- `hash`: replaces the value with a keyed HMAC-SHA256 token such as `<pan:9f2c61d0a4b7>`. The same person gets the same token across lines, so you can still follow one customer through a trace, but the value cannot be read back without the key.
- `label`: replaces the value with its type: `<aadhaar>`.

Each changed log record or span gets a `dpdp.redacted` attribute with counts, such as `aadhaar:1,pan:2`, so you can see what was removed without seeing it.

## Configuration

```yaml
processors:
  dpdpguard:
    mode: mask                    # mask | hash | label
    hash_key: ${env:DPDP_HASH_KEY}  # required for hash; 16+ bytes
    bare_mobile: true             # also match 10-digit numbers with no +91 or 0
    ignore_keys: [awb, order_id]  # fields whose values are never personal data
    disabled: [voter_id]          # switch off detectors you don't need
    resource_attributes: true
    summary_attribute: dpdp.redacted
```

It walks log bodies (including nested maps and lists), log attributes, span names, span attributes, status messages, events and links, metric data-point attributes, and resource attributes.

## Build and run

```bash
go install go.opentelemetry.io/collector/cmd/builder@v0.167.0
builder --config collector/builder-config.yaml     # builds collector/dist/otelcol-dpdp
./collector/dist/otelcol-dpdp --config collector/config.yaml
./scripts/e2e.sh                                   # sends OTLP data with made-up IDs and checks nothing leaks
```

## Results

All numbers below come from the commands shown, run on Jan 1 2027 on a 4-core Intel Xeon 2.10 GHz machine. The data is synthetic: every identifier is generated from a fixed seed in `synth/` and belongs to no one.

**Accuracy** (`go run ./cmd/accuracy -lines 100000`, full output in `bench/accuracy.json`). 100,000 log lines with 122,186 planted identifiers, mixed with look-alikes: courier AWB numbers, order IDs with wrong check digits, epoch timestamps, hex trace IDs, IFSC codes and SKUs.

| | Found | False alarms | Missed |
|---|---|---|---|
| dpdp-guard, default settings | 122,186 | 2,631 | 0 |
| dpdp-guard, `ignore_keys: [awb, order_id]` | 122,186 | 0 | 0 |
| Naive regex filter, on the 6 types both cover | 67,211 of 73,314 | 114,974 | 6,103 |

On those six shared types, dpdp-guard raised 97.7% fewer false alarms than the naive regexes and missed none. The 2,631 default false alarms are 12-digit courier AWB numbers that pass the Aadhaar checksum by chance (about 1 in 10 random numbers do); naming the field in `ignore_keys` removes them.

Because the test data uses the same formats the detectors know, perfect recall here does not prove perfect recall on real logs. Treat it as a regression test, and check a sample of your own logs before relying on it.

**Throughput** (`go test -bench=BenchmarkLogs -cpu 1` in `processor/dpdpguardprocessor`, output in `bench/throughput.txt`): about 50,000-54,000 log records per second with Go limited to one CPU core (garbage collection included), and about 61,000-63,000 with four cores available, in batches of 1,000 records.

**End to end** (`scripts/e2e.sh`, output in `bench/e2e.txt`): a Collector built with this processor received OTLP/HTTP logs and traces carrying a made-up Aadhaar number, PAN, UPI ID and phone number, and none of them reached the exporter; the ignored `awb` field passed through unchanged.

**Tests:** 17 unit and fuzz tests across `detect`, `redact` and the processor, run with `-race` in CI.

## Layout

- `detect/` finds identifiers; no dependencies.
- `redact/` applies mask, hash or label.
- `processor/dpdpguardprocessor/` is the Collector processor (its own Go module).
- `collector/` has the builder manifest and an example pipeline.
- `synth/`, `cmd/accuracy`, `cmd/fakeid` make test data and measure accuracy.

## Limits and next steps

- Names, addresses and free-text health details are not detected; they need NLP and are out of scope for now.
- Passport and driving licence numbers are not detected yet.
- Planned: a Helm chart for the Collector, self-metrics (redaction counts per type) and a test set built from real, consented log samples.

## License

MIT
