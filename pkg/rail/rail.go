// Package rail provides unified auto-detecting inspection across all railhook/raillint formats:
// CLM, AAR S-918 AEI RFID hex tags, S-918A wayside consists, UIC 12-digit EVNs,
// Rail X12 (404/417/410/418/322), and EU Telematics TSI / TAF TSI XML.
package rail

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/dnoe/raillint/pkg/aei"
	"github.com/dnoe/raillint/pkg/clm"
	"github.com/dnoe/raillint/pkg/evn"
	"github.com/dnoe/raillint/pkg/railx12"
	"github.com/dnoe/raillint/pkg/teltsi"
)

const SchemaVersion = "railhook.inspect/v1"

// InspectOptions configures unified inspection.
type InspectOptions struct {
	Lookup    *clm.LookupTable
	Demurrage clm.DemurrageOptions
	NowUTC    time.Time
}

// InspectionReport is the unified JSON envelope emitted by raillint and railhook.dev.
type InspectionReport struct {
	Schema     string                `json:"schema"`
	OK         bool                  `json:"ok"`
	Format     string                `json:"format"` // clm, aei_tag, aei_consist, evn, rail_x12, tel_tsi_xml
	CLM        *clm.BatchResult      `json:"clm,omitempty"`
	Demurrage  *clm.TimelineReport   `json:"demurrage,omitempty"`
	AEITag     *aei.Tag              `json:"aei_tag,omitempty"`
	AEIConsist *aei.ConsistReport    `json:"aei_consist,omitempty"`
	EVN        *evn.EVN              `json:"evn,omitempty"`
	RailX12    *railx12.Document     `json:"rail_x12,omitempty"`
	TELTSI     *teltsi.Document      `json:"tel_tsi,omitempty"`
	Profiles   []teltsi.ProfileAudit `json:"profiles,omitempty"`
	Error      string                `json:"error,omitempty"`
}

// DetectFormat identifies the wire format from raw bytes without mutating state.
func DetectFormat(raw []byte) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(bytes.TrimSpace(raw)), "\xef\xbb\xbf"))
	if trimmed == "" {
		return "unknown"
	}
	if strings.HasPrefix(trimmed, "<") {
		return "tel_tsi_xml"
	}
	if strings.HasPrefix(trimmed, "ISA") && len(trimmed) >= 106 {
		return "rail_x12"
	}
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "AEM ") || strings.HasPrefix(upper, "AEM,") || strings.HasPrefix(upper, "AEM|") ||
		strings.HasPrefix(upper, "AEI ") || strings.HasPrefix(upper, "AEI,") || strings.HasPrefix(upper, "AEI|") {
		return "aei_consist"
	}
	// Single-line 32-char hex -> AEI tag
	compact := strings.NewReplacer(" ", "", "-", "", ":", "").Replace(strings.TrimPrefix(upper, "0X"))
	if !strings.ContainsAny(trimmed, "\r\n") && len(compact) == 32 {
		if _, err := hex.DecodeString(compact); err == nil {
			return "aei_tag"
		}
	}
	// Single-line 12-digit numeric -> EVN
	normEVN := evn.Normalize(trimmed)
	if !strings.ContainsAny(trimmed, "\r\n") && len(normEVN) == 12 && isAllDigits(normEVN) {
		return "evn"
	}
	return "clm"
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

// Inspect auto-detects the rail format and returns a normalized InspectionReport.
// XXE and PHI errors are always returned directly as errors so callers can fail closed with HTTP 422.
func Inspect(raw []byte, opts InspectOptions) (InspectionReport, error) {
	if err := teltsi.EnforceNonPHI(raw); err != nil {
		return InspectionReport{}, err
	}
	format := DetectFormat(raw)
	rep := InspectionReport{Schema: SchemaVersion, Format: format}

	switch format {
	case "tel_tsi_xml":
		doc, err := teltsi.ParsePrechecked(raw)
		if err != nil {
			if errors.Is(err, teltsi.ErrXXEForbidden) || errors.Is(err, teltsi.ErrPHIProhibited) ||
				errors.Is(err, teltsi.ErrDeepNesting) || errors.Is(err, teltsi.ErrOversized) ||
				errors.Is(err, teltsi.ErrTooComplex) {
				return InspectionReport{}, err
			}
			rep.Error = err.Error()
			return rep, err
		}
		rep.OK = doc.OK
		rep.TELTSI = &doc
		rep.Profiles = teltsi.AuditProfiles(doc)
		return rep, nil

	case "rail_x12":
		doc, err := railx12.Parse(raw)
		if err != nil {
			rep.Error = err.Error()
			return rep, err
		}
		rep.OK = doc.OK
		rep.RailX12 = &doc
		return rep, nil

	case "aei_tag":
		tag, err := aei.DecodeHex(string(raw))
		if err != nil {
			rep.Error = err.Error()
			return rep, err
		}
		rep.OK = tag.ChecksumValid
		rep.AEITag = &tag
		return rep, nil

	case "aei_consist":
		c, err := aei.ParseConsist(raw)
		if err != nil {
			rep.Error = err.Error()
			return rep, err
		}
		rep.OK = c.OK
		rep.AEIConsist = &c
		return rep, nil

	case "evn":
		parsed, err := evn.Parse(string(raw))
		rep.EVN = &parsed
		rep.OK = err == nil && parsed.Valid
		if err != nil {
			rep.Error = err.Error()
		}
		return rep, nil

	case "clm":
		batch, err := clm.Parse(raw, clm.ParseOptions{Lookup: opts.Lookup})
		if err != nil {
			rep.CLM = &batch
			rep.Error = err.Error()
			return rep, err
		}
		dopts := opts.Demurrage
		if dopts.NowUTC.IsZero() && !opts.NowUTC.IsZero() {
			dopts.NowUTC = opts.NowUTC
		}
		tl := clm.AnalyzeTimeline(batch.Records, dopts)
		rep.OK = batch.OK
		rep.CLM = &batch
		rep.Demurrage = &tl
		return rep, nil

	default:
		err := errors.New("unable to detect freight rail message format")
		rep.Error = err.Error()
		return rep, err
	}
}
