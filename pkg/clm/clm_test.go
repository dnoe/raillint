package clm

import (
	"testing"
	"time"
)

func TestParseAndDemurrageTimeline(t *testing.T) {
	raw := "BBNSF742108YL2604010800CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n" +
		"BBNSF742108ZE2604021200CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n" +
		"BBNSF742108BE2604021400CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n" +
		"BBNSF742108NE2604021500CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n" +
		"BBNSF742108RE2604050800CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n"
	batch, err := Parse([]byte(raw), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !batch.OK || batch.RecordCount != 5 {
		t.Fatalf("expected 5 valid records, got ok=%v count=%d errs=%v", batch.OK, batch.RecordCount, batch.Errors)
	}
	tl := AnalyzeTimeline(batch.Records, DemurrageOptions{FreeTimeMinutes: 2880, DailyRateCents: 7500})
	if tl.EquipmentCount != 1 {
		t.Fatalf("expected 1 equipment timeline, got %d", tl.EquipmentCount)
	}
	item := tl.Timelines[0]
	// 2026-04-01 08:00 -> 2026-04-05 08:00 = 96 hours = 5760 min; 5760 - 2880 = 2880 min = 2 billable days = $150.00
	if item.DwellMinutes != 5760 || item.BillableDays != 2 || item.EstimatedDemurrageCents != 15000 {
		t.Fatalf("unexpected demurrage math: %+v", item)
	}
	if !item.BadOrderActive || !item.NoBillHoldActive {
		t.Fatalf("expected bad order & no-bill active flags: %+v", item)
	}
}

func TestFormatRoundTrip(t *testing.T) {
	rec := Record{
		ReportingMark: "UP",
		CarNumber:     "12345",
		SightingCode:  "Z",
		LoadStatus:    "L",
		RawTimestamp:  "2604101030",
		TimeZoneCode:  "C",
		City:          "OMAHA",
		State:         "NE",
		SPLC:          "553200",
		ReportingSCAC: "UP",
		TrainSymbol:   "MNPOG10",
		DestCity:      "DENVER",
		DestState:     "CO",
		DestSPLC:      "744300",
	}
	line, err := FormatRecord(rec)
	if err != nil {
		t.Fatalf("FormatRecord: %v", err)
	}
	if len(line) != 80 {
		t.Fatalf("expected 80 bytes, got %d", len(line))
	}
	parsed, err := Parse([]byte(line), ParseOptions{
		Lookup: &LookupTable{SPLC: map[string]StationInfo{"553200": {Name: "Omaha Yard", State: "NE"}}},
	})
	if err != nil || !parsed.OK {
		t.Fatalf("round-trip Parse failed: %v %+v", err, parsed)
	}
	got := parsed.Records[0]
	if got.EquipmentID != "UP12345" || got.StationNameBYO != "Omaha Yard" {
		t.Fatalf("unexpected round-trip record: %+v", got)
	}
}

func TestStaleConstructivePlacement(t *testing.T) {
	raw := "BNS  400100YL2604010800EPITTSBG  PA218500NS  11N         PITTSBG  PA218500      \n"
	batch, err := Parse([]byte(raw), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	now, _ := time.Parse(time.RFC3339, "2026-04-06T13:00:00Z")
	tl := AnalyzeTimeline(batch.Records, DemurrageOptions{NowUTC: now})
	found := false
	for _, f := range tl.Timelines[0].Flags {
		if f == "STALE_CONSTRUCTIVE_PLACEMENT" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected STALE_CONSTRUCTIVE_PLACEMENT flag, got %+v", tl.Timelines[0].Flags)
	}
}

func TestMultiCycleZeroRateAndEmptyNotRelease(t *testing.T) {
	// Cycle 1: Y 04-01 08:00 -> E (empty movement, must NOT close!) -> R 04-04 08:00 (3d = 4320m -> 1d billable)
	// Cycle 2: Y 04-10 08:00 -> R 04-13 08:00 (3d = 4320m -> 1d billable)
	// Transit gap (04-04 -> 04-10) must NOT be billed!
	raw := "BBNSF742108YL2604010800CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n" +
		"BBNSF742108EE2604020800CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n" +
		"BBNSF742108RE2604040800CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n" +
		"BBNSF742108YL2604100800CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n" +
		"BBNSF742108RE2604130800CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n"
	batch, err := Parse([]byte(raw), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tl := AnalyzeTimeline(batch.Records, DemurrageOptions{FreeTimeMinutes: 2880, DailyRateCents: 7500})
	item := tl.Timelines[0]
	if len(item.Cycles) != 2 || item.DwellMinutes != 8640 || item.BillableDays != 2 || item.EstimatedDemurrageCents != 15000 {
		t.Fatalf("unexpected multi-cycle demurrage: %+v", item)
	}
	// Explicit DailyRateCents: 0 must stay 0 (not overridden to 7500)
	tlZero := AnalyzeTimeline(batch.Records, DemurrageOptions{FreeTimeMinutes: 2880, DailyRateCents: 0})
	if tlZero.DailyRateCents != 0 || tlZero.TotalDemurrageCents != 0 {
		t.Fatalf("expected zero demurrage rate honored, got %+v", tlZero)
	}
	// Summer DST: April 10 is CDT (UTC-5), so 08:00 CDT = 13:00Z
	if batch.Records[3].TimestampUTC != "2026-04-10T13:00:00Z" {
		t.Fatalf("expected CDT DST UTC-5 (13:00Z), got %s", batch.Records[3].TimestampUTC)
	}
}

func FuzzParseCLM(f *testing.F) {
	f.Add([]byte("BBNSF742108YL2604010800CCHICAGO  IL380000BNSFQLACHICHG   CHICAGO  IL380000      \n"))
	f.Add([]byte("UP  001234AE2601010000U"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data, ParseOptions{})
	})
}
