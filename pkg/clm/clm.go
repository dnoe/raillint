// Package clm parses and formats fixed-width North American Car Location Message (CLM)
// records and computes deterministic demurrage/detention timelines using int64 math.
// No proprietary Railinc/AAR/NMFTA reference master tables are bundled.
package clm

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const MaxPayloadBytes = 16 << 20

var (
	ErrEmpty     = errors.New("CLM payload is empty")
	ErrOversized = errors.New("CLM payload exceeds 16 MiB limit")
	ErrInvalid   = errors.New("CLM record format error")
)

// SightingInfo describes a North American CLM sighting event code.
type SightingInfo struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	Category string `json:"category"` // movement, placement, release, interchange, exception, hold, shop
}

var sightingCodes = map[string]SightingInfo{
	"A": {Code: "A", Name: "Arrival at in-transit station", Category: "movement"},
	"B": {Code: "B", Name: "Bad order / mechanical defect", Category: "exception"},
	"C": {Code: "C", Name: "Constructive placement (legacy alias)", Category: "placement"},
	"D": {Code: "D", Name: "Departure from station", Category: "movement"},
	"E": {Code: "E", Name: "Empty movement / reported empty", Category: "movement"},
	"F": {Code: "F", Name: "Released from bad order / repair complete", Category: "shop"},
	"G": {Code: "G", Name: "Gate / intermodal arrival", Category: "movement"},
	"H": {Code: "H", Name: "Hold at yard / rail hold", Category: "hold"},
	"I": {Code: "I", Name: "Interchange delivery to connecting carrier", Category: "interchange"},
	"J": {Code: "J", Name: "Interchange junction receipt", Category: "interchange"},
	"K": {Code: "K", Name: "Local switch / pull from industry", Category: "movement"},
	"L": {Code: "L", Name: "Loaded movement / reported loaded", Category: "movement"},
	"M": {Code: "M", Name: "Move / in-yard spot", Category: "movement"},
	"N": {Code: "N", Name: "No-bill hold (missing waybill)", Category: "hold"},
	"O": {Code: "O", Name: "Ordered / spotted order received", Category: "movement"},
	"P": {Code: "P", Name: "Pulled / released from customer siding", Category: "release"},
	"Q": {Code: "Q", Name: "Equipment quality / inspection notice", Category: "shop"},
	"R": {Code: "R", Name: "Released by consignee/shipper", Category: "release"},
	"S": {Code: "S", Name: "Sighting / passing report", Category: "movement"},
	"T": {Code: "T", Name: "Transfer / transload", Category: "movement"},
	"U": {Code: "U", Name: "Unloaded / empty notification", Category: "release"},
	"V": {Code: "V", Name: "Void / cancellation sighting", Category: "exception"},
	"W": {Code: "W", Name: "Waybill release / billed release", Category: "release"},
	"X": {Code: "X", Name: "Actual placement (alias)", Category: "placement"},
	"Y": {Code: "Y", Name: "Constructive placement", Category: "placement"},
	"Z": {Code: "Z", Name: "Actual placement at customer track", Category: "placement"},
}

// DescribeSighting returns metadata for a single-letter CLM sighting code.
func DescribeSighting(code string) (SightingInfo, bool) {
	info, ok := sightingCodes[strings.ToUpper(strings.TrimSpace(code))]
	return info, ok
}

// StationInfo is an optional caller-supplied BYO station metadata entry.
type StationInfo struct {
	Name  string `json:"name"`
	State string `json:"state"`
	FSAC  string `json:"fsac,omitempty"`
}

// CommodityInfo is an optional caller-supplied BYO commodity metadata entry.
type CommodityInfo struct {
	Description string `json:"description"`
	Hazmat      bool   `json:"hazmat,omitempty"`
}

// LookupTable holds optional tenant-supplied reference mappings (no proprietary tables bundled).
type LookupTable struct {
	SPLC    map[string]StationInfo   `json:"splc,omitempty"`
	STCC    map[string]CommodityInfo `json:"stcc,omitempty"`
	Rule260 map[string]string        `json:"rule260,omitempty"`
}

// Record represents a single parsed CLM sighting record.
type Record struct {
	LineNumber     int      `json:"line_number"`
	Layout         string   `json:"layout"` // clm_b, clm_d, clm_80, clm_132
	EquipmentID    string   `json:"equipment_id"`
	ReportingMark  string   `json:"reporting_mark"`
	CarNumber      string   `json:"car_number"`
	SightingCode   string   `json:"sighting_code"`
	SightingName   string   `json:"sighting_name,omitempty"`
	SightingCat    string   `json:"sighting_category,omitempty"`
	LoadStatus     string   `json:"load_status"` // L or E
	TimestampUTC   string   `json:"timestamp_utc"`
	RawTimestamp   string   `json:"raw_timestamp"`
	TimeZoneCode   string   `json:"tz_code"`
	City           string   `json:"city,omitempty"`
	State          string   `json:"state,omitempty"`
	SPLC           string   `json:"splc,omitempty"`
	SPLCValid      bool     `json:"splc_valid"`
	StationNameBYO string   `json:"station_name_byo,omitempty"`
	ReportingSCAC  string   `json:"reporting_scac,omitempty"`
	TrainSymbol    string   `json:"train_symbol,omitempty"`
	DestCity       string   `json:"dest_city,omitempty"`
	DestState      string   `json:"dest_state,omitempty"`
	DestSPLC       string   `json:"dest_splc,omitempty"`
	JunctionBYO    string   `json:"junction_byo,omitempty"`
	RawLine        string   `json:"raw_line,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

// ParseOptions configures CLM parsing.
type ParseOptions struct {
	Lookup     *LookupTable
	IncludeRaw bool
}

// BatchResult holds parsed records and structural findings from a CLM batch.
type BatchResult struct {
	OK           bool     `json:"ok"`
	RecordCount  int      `json:"record_count"`
	ErrorCount   int      `json:"error_count"`
	WarningCount int      `json:"warning_count"`
	Records      []Record `json:"records"`
	Errors       []string `json:"errors,omitempty"`
}

func tzOffset(code string) (time.Duration, bool) {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "E":
		return -5 * time.Hour, true
	case "C":
		return -6 * time.Hour, true
	case "M":
		return -7 * time.Hour, true
	case "P":
		return -8 * time.Hour, true
	case "A":
		return -4 * time.Hour, true
	case "U", "Z", "G", "":
		return 0, true
	default:
		return 0, false
	}
}

// nthWeekdayOfMonth returns the day-of-month (1-indexed) of the nth occurrence of wd (n>=1).
func nthWeekdayOfMonth(year int, month time.Month, wd time.Weekday, n int) int {
	first := time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
	diff := (int(wd) - int(first.Weekday()) + 7) % 7
	return 1 + diff + (n-1)*7
}

// lastWeekdayOfMonth returns the day-of-month of the last occurrence of wd in month.
func lastWeekdayOfMonth(year int, month time.Month, wd time.Weekday) int {
	next := time.Date(year, month+1, 1, 0, 0, 0, 0, time.UTC)
	last := next.AddDate(0, 0, -1)
	diff := (int(last.Weekday()) - int(wd) + 7) % 7
	return last.Day() - diff
}

// isNorthAmericaDST reports whether local wall-clock time t falls in US/Canada prevailing DST.
// Pure deterministic calculation avoids embedding tzdata in WebAssembly builds.
func isNorthAmericaDST(t time.Time) bool {
	y := t.Year()
	if y < 1987 {
		return false
	}
	var start, end time.Time
	if y >= 2007 {
		start = time.Date(y, time.March, nthWeekdayOfMonth(y, time.March, time.Sunday, 2), 2, 0, 0, 0, time.UTC)
		end = time.Date(y, time.November, nthWeekdayOfMonth(y, time.November, time.Sunday, 1), 2, 0, 0, 0, time.UTC)
	} else {
		start = time.Date(y, time.April, nthWeekdayOfMonth(y, time.April, time.Sunday, 1), 2, 0, 0, 0, time.UTC)
		end = time.Date(y, time.October, lastWeekdayOfMonth(y, time.October, time.Sunday), 2, 0, 0, 0, time.UTC)
	}
	wall := time.Date(y, t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, time.UTC)
	return !wall.Before(start) && wall.Before(end)
}

func parseCLMTimestamp(yyMMddHHmm, tzCode string) (time.Time, string, error) {
	s := strings.TrimSpace(yyMMddHHmm)
	if len(s) == 10 {
		yy, err := strconv.Atoi(s[0:2])
		if err != nil {
			return time.Time{}, "", fmt.Errorf("invalid year %q", s[0:2])
		}
		year := 2000 + yy
		if yy >= 70 {
			year = 1900 + yy
		}
		s = fmt.Sprintf("%04d%s", year, s[2:])
	}
	if len(s) != 12 {
		return time.Time{}, "", fmt.Errorf("invalid CLM timestamp %q (expected 10 or 12 digits)", yyMMddHHmm)
	}
	t, err := time.Parse("200601021504", s)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("invalid CLM date/time %q: %w", yyMMddHHmm, err)
	}
	normTZ := strings.ToUpper(strings.TrimSpace(tzCode))
	off, ok := tzOffset(normTZ)
	if !ok {
		return t.UTC(), "U", fmt.Errorf("unknown timezone code %q", tzCode)
	}
	switch normTZ {
	case "E", "C", "M", "P", "A":
		if isNorthAmericaDST(t) {
			off += time.Hour
		}
	}
	loc := time.FixedZone(normTZ, int(off/time.Second))
	local := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, loc)
	return local.UTC(), normTZ, nil
}

// ValidateReportingMark checks North American 1-4 uppercase letter reporting marks.
func ValidateReportingMark(mark string) bool {
	m := strings.TrimSpace(mark)
	if len(m) < 1 || len(m) > 4 {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

// ValidateSPLC performs structural validation on a 6-digit or 9-digit SPLC string.
func ValidateSPLC(splc string) bool {
	s := strings.TrimSpace(splc)
	if len(s) != 6 && len(s) != 9 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func safeSlice(line string, start, end int) string {
	if start >= len(line) {
		return ""
	}
	if end > len(line) {
		end = len(line)
	}
	return strings.TrimSpace(line[start:end])
}

func parseFixedLine(line string, lineNo int, opts ParseOptions) (Record, error) {
	if len(line) < 28 {
		return Record{}, fmt.Errorf("line %d: length %d too short for CLM fixed-width layout (minimum 28)", lineNo, len(line))
	}
	prefix := line[0]
	var rec Record
	rec.LineNumber = lineNo
	if opts.IncludeRaw {
		rec.RawLine = line
	}

	off := 0
	if (prefix == 'B' || prefix == 'D') && len(line) >= 24 && isDigitRange(line, 5, 11) {
		if prefix == 'B' {
			rec.Layout = "clm_b"
		} else {
			rec.Layout = "clm_d"
		}
		off = 1
	} else {
		if len(line) > 80 {
			rec.Layout = "clm_132"
		} else {
			rec.Layout = "clm_80"
		}
		off = 0
	}

	mark := strings.ToUpper(safeSlice(line, off+0, off+4))
	numRaw := safeSlice(line, off+4, off+10)
	if !ValidateReportingMark(mark) {
		return Record{}, fmt.Errorf("line %d: invalid reporting mark %q", lineNo, mark)
	}
	if numRaw == "" || !isAllDigits(numRaw) {
		return Record{}, fmt.Errorf("line %d: invalid car number %q", lineNo, numRaw)
	}
	numTrim := strings.TrimLeft(numRaw, "0")
	if numTrim == "" {
		numTrim = "0"
	}

	sighting := strings.ToUpper(safeSlice(line, off+10, off+11))
	if sighting == "" || len(sighting) != 1 || sighting[0] < 'A' || sighting[0] > 'Z' {
		return Record{}, fmt.Errorf("line %d: invalid sighting code %q", lineNo, sighting)
	}
	loadStatus := strings.ToUpper(safeSlice(line, off+11, off+12))
	if loadStatus != "L" && loadStatus != "E" {
		rec.Warnings = append(rec.Warnings, fmt.Sprintf("non-standard load/empty flag %q (expected L or E)", loadStatus))
	}

	// Support both 10-digit YYMMDDHHMM and 12-digit YYYYMMDDHHMM fixed-width timestamps.
	tsShift := 0
	if len(line) >= off+25 && isDigitRangeExact(line, off+12, off+24) {
		if _, ok := tzOffset(line[off+24 : off+25]); ok && !isAllDigits(line[off+24:off+25]) {
			tsShift = 2
		}
	}
	rawTS := safeSlice(line, off+12, off+22+tsShift)
	tzCode := safeSlice(line, off+22+tsShift, off+23+tsShift)
	tsUTC, normTZ, err := parseCLMTimestamp(rawTS, tzCode)
	if err != nil {
		return Record{}, fmt.Errorf("line %d: %w", lineNo, err)
	}

	rec.ReportingMark = mark
	rec.CarNumber = numTrim
	rec.EquipmentID = mark + numTrim
	rec.SightingCode = sighting
	if info, ok := DescribeSighting(sighting); ok {
		rec.SightingName = info.Name
		rec.SightingCat = info.Category
	}
	rec.LoadStatus = loadStatus
	rec.RawTimestamp = rawTS
	rec.TimeZoneCode = normTZ
	rec.TimestampUTC = tsUTC.Format(time.RFC3339)

	fo := off + tsShift
	rec.City = safeSlice(line, fo+23, fo+32)
	rec.State = strings.ToUpper(safeSlice(line, fo+32, fo+34))
	rec.SPLC = safeSlice(line, fo+34, fo+40)
	if rec.SPLC != "" {
		rec.SPLCValid = ValidateSPLC(rec.SPLC)
		if !rec.SPLCValid {
			rec.Warnings = append(rec.Warnings, fmt.Sprintf("invalid SPLC structure %q", rec.SPLC))
		}
	}
	rec.ReportingSCAC = strings.ToUpper(safeSlice(line, fo+40, fo+44))
	rec.TrainSymbol = safeSlice(line, fo+44, fo+56)
	rec.DestCity = safeSlice(line, fo+56, fo+65)
	rec.DestState = strings.ToUpper(safeSlice(line, fo+65, fo+67))
	rec.DestSPLC = safeSlice(line, fo+67, fo+73)
	if rec.DestSPLC != "" && !ValidateSPLC(rec.DestSPLC) {
		rec.Warnings = append(rec.Warnings, fmt.Sprintf("invalid destination SPLC structure %q", rec.DestSPLC))
	}

	rule260 := safeSlice(line, fo+73, fo+79)
	if opts.Lookup != nil {
		if st, ok := opts.Lookup.SPLC[rec.SPLC]; ok {
			rec.StationNameBYO = st.Name
		}
		if rule260 != "" {
			if j, ok := opts.Lookup.Rule260[rule260]; ok {
				rec.JunctionBYO = j
			}
		}
	}
	if len(line) > 132 {
		rec.Warnings = append(rec.Warnings, fmt.Sprintf("line length %d exceeds 132-byte CLM layout", len(line)))
	}
	return rec, nil
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func isDigitRange(s string, start, end int) bool {
	if end > len(s) {
		return false
	}
	sub := strings.TrimSpace(s[start:end])
	return isAllDigits(sub)
}

func isDigitRangeExact(s string, start, end int) bool {
	if end > len(s) || end <= start {
		return false
	}
	return isAllDigits(s[start:end])
}

// Parse parses a multi-line North American CLM batch using single-pass byte-slice line scanning.
func Parse(raw []byte, opts ParseOptions) (BatchResult, error) {
	if len(raw) > MaxPayloadBytes {
		return BatchResult{}, ErrOversized
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return BatchResult{}, ErrEmpty
	}
	var res BatchResult
	lineNo := 0
	for len(trimmed) > 0 {
		lineNo++
		var lineBytes []byte
		if idx := bytes.IndexByte(trimmed, '\n'); idx >= 0 {
			lineBytes = trimmed[:idx]
			trimmed = trimmed[idx+1:]
		} else {
			lineBytes = trimmed
			trimmed = nil
		}
		lineBytes = bytes.TrimRight(lineBytes, "\r")
		if len(bytes.TrimSpace(lineBytes)) == 0 {
			continue
		}
		rec, err := parseFixedLine(string(lineBytes), lineNo, opts)
		if err != nil {
			res.ErrorCount++
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		res.WarningCount += len(rec.Warnings)
		res.Records = append(res.Records, rec)
	}
	res.RecordCount = len(res.Records)
	if res.RecordCount == 0 && res.ErrorCount > 0 {
		return res, fmt.Errorf("%w: %s", ErrInvalid, res.Errors[0])
	}
	res.OK = res.ErrorCount == 0
	return res, nil
}

// FormatRecord serializes a Record as an 80-byte CLM B-layout line.
func FormatRecord(r Record) (string, error) {
	if !ValidateReportingMark(r.ReportingMark) {
		return "", fmt.Errorf("invalid reporting mark %q", r.ReportingMark)
	}
	if !isAllDigits(r.CarNumber) || len(r.CarNumber) > 6 {
		return "", fmt.Errorf("invalid car number %q", r.CarNumber)
	}
	code := strings.ToUpper(strings.TrimSpace(r.SightingCode))
	if len(code) != 1 || code[0] < 'A' || code[0] > 'Z' {
		return "", fmt.Errorf("invalid sighting code %q", r.SightingCode)
	}
	le := strings.ToUpper(strings.TrimSpace(r.LoadStatus))
	if le != "L" && le != "E" {
		le = "E"
	}
	rawTS := strings.TrimSpace(r.RawTimestamp)
	if len(rawTS) != 10 {
		t, err := time.Parse(time.RFC3339, r.TimestampUTC)
		if err != nil {
			return "", fmt.Errorf("missing valid RawTimestamp or TimestampUTC: %w", err)
		}
		rawTS = t.UTC().Format("0601021504")
	}
	tz := strings.ToUpper(strings.TrimSpace(r.TimeZoneCode))
	if len(tz) != 1 {
		tz = "U"
	}
	line := fmt.Sprintf("B%-4s%06d%s%s%10s%s%-9s%-2s%-6s%-4s%-12s%-9s%-2s%-6s%-6s",
		trunc(strings.ToUpper(r.ReportingMark), 4),
		mustAtoi(r.CarNumber),
		code,
		le,
		rawTS,
		tz,
		trunc(strings.ToUpper(r.City), 9),
		trunc(strings.ToUpper(r.State), 2),
		trunc(r.SPLC, 6),
		trunc(strings.ToUpper(r.ReportingSCAC), 4),
		trunc(strings.ToUpper(r.TrainSymbol), 12),
		trunc(strings.ToUpper(r.DestCity), 9),
		trunc(strings.ToUpper(r.DestState), 2),
		trunc(r.DestSPLC, 6),
		"",
	)
	if len(line) < 80 {
		line += strings.Repeat(" ", 80-len(line))
	}
	return line[:80], nil
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func mustAtoi(s string) int {
	v, _ := strconv.Atoi(s)
	return v
}
