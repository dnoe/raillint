# raillint

100% offline, zero-float, zero-dependency Go library, CLI, and stdio MCP server for transatlantic freight rail telemetry and messaging:

- **North America**
  - Fixed-width **CLM** (`B`/`D`/80/132-byte layouts), sighting codes (`A`–`Z`), constructive placement (`Y`/`C`) vs. actual placement (`Z`/`X`) demurrage clocks, bad-order (`B`/`F`) and no-bill (`N`) alerts.
  - **AAR S-918** 128-bit passive RFID AEI tag decoder/encoder & **S-918A** wayside consist parser with axle reconciliation.
  - **Rail ANSI X12** structural parser & validator (`404` BOL, `417` Waybill Interchange, `410` Freight Invoice, `418` Advance Consist, `322` Terminal/Intermodal Ramp) plus `997`/`999` Functional/Implementation Acknowledgment synthesis.
- **Europe**
  - **UIC 12-digit European Vehicle Number (EVN)** parser and Luhn mod-10 check-digit calculator (`pkg/evn`).
  - **EU Telematics TSI (`Regulation (EU) 2026/253`, v4.0) & TAF TSI XML** (`TrainCompositionMessage`, `PathDetailsMessage`, `WagonDepartureNotice`, `WagonArrivalNotice`, `TrainRunningForecastMessage`, `ConsignmentOrderMessage`) with byte-0 XXE/DTD/depth firewalls and **EU eFTI (July 9, 2027)** readiness audits.

## IP Hygiene

No proprietary Railinc, AAR, or NMFTA reference master tables (STCC, SPLC, OPSL/CSM/Rule 260, Umler, or CRB Price Master) are bundled. Callers may supply optional BYO lookup tables at runtime via `clm.LookupTable`.

## Install & Usage

```sh
go install github.com/dnoe/raillint/cmd/raillint@v0.1.0

raillint check message.edi
raillint clm --free-time-min 2880 --daily-rate-cents 7500 sightings.clm
raillint aei consist.txt
raillint evn "31 80 4950 001-6"
raillint ack --type 997 bol_404.edi
raillint redact invoice_410.edi
raillint mcp
```

Hosted API, SFTP/SMTP intake, signed webhooks, and demurrage alerts: https://railhook.dev

## License

MIT — Copyright (c) 2026 Dan Noé (isomerica labs)
