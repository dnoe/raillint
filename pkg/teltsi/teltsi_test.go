package teltsi

import (
	"errors"
	"testing"

	"github.com/dnoe/raillint/pkg/evn"
)

func validTrainCompXML() string {
	cd1, _ := evn.ComputeCheckDigit("31804950001")
	cd2, _ := evn.ComputeCheckDigit("31804950002")
	return `<?xml version="1.0" encoding="UTF-8"?>
<TrainCompositionMessage schemaVersion="4.0">
  <MessageIdentifier>MSG-2026-0001</MessageIdentifier>
  <MessageDateTime>2026-04-10T09:00:00Z</MessageDateTime>
  <Sender>2180</Sender>
  <Recipient>2187</Recipient>
  <TrainOperationalIdentification><Core>TR45012</Core></TrainOperationalIdentification>
  <OriginLocation>DEHAM</OriginLocation>
  <DestinationLocation>FRPAR</DestinationLocation>
  <PlannedDepartureDateTime>2026-04-10T10:00:00Z</PlannedDepartureDateTime>
  <PlannedArrivalDateTime>2026-04-10T22:00:00Z</PlannedArrivalDateTime>
  <TrainWeight>120000</TrainWeight>
  <TrainLength>360</TrainLength>
  <ConsignmentOrderNumber>ECN-900123</ConsignmentOrderNumber>
  <EFTIPlatformID>EFTI-DE-01</EFTIPlatformID>
  <WagonData>
    <WagonNumberFreight>31804950001` + string(cd1) + `</WagonNumberFreight>
    <WagonWeight>60000</WagonWeight>
    <WagonLengthDM>180</WagonLengthDM>
  </WagonData>
  <WagonData>
    <WagonNumberFreight>31804950002` + string(cd2) + `</WagonNumberFreight>
    <WagonWeight>60000</WagonWeight>
    <WagonLengthDM>180</WagonLengthDM>
  </WagonData>
</TrainCompositionMessage>`
}

func TestParseAndAuditTELTSI(t *testing.T) {
	doc, err := Parse([]byte(validTrainCompXML()))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !doc.OK || len(doc.Wagons) != 2 || doc.ComputedTotalWeightKG != 120000 {
		t.Fatalf("unexpected TEL TSI doc: %+v", doc)
	}
	audits := AuditProfiles(doc)
	if len(audits) != 2 || !audits[0].Ready || !audits[1].Ready {
		t.Fatalf("expected both TEL TSI 2026 and eFTI 2027 ready: %+v", audits)
	}
}

func TestXXEAndPHIFirewalls(t *testing.T) {
	xxe := `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><TrainCompositionMessage>&xxe;</TrainCompositionMessage>`
	if _, err := Parse([]byte(xxe)); !errors.Is(err, ErrXXEForbidden) {
		t.Fatalf("expected ErrXXEForbidden, got %v", err)
	}
	phi := `<TrainCompositionMessage><patientName>Jane Doe</patientName></TrainCompositionMessage>`
	if _, err := Parse([]byte(phi)); !errors.Is(err, ErrPHIProhibited) {
		t.Fatalf("expected ErrPHIProhibited, got %v", err)
	}
}

func TestInvalidAndNegativeMeasures(t *testing.T) {
	cd1, _ := evn.ComputeCheckDigit("31804950001")
	xmlIn := `<?xml version="1.0" encoding="UTF-8"?>
<TrainCompositionMessage schemaVersion="4.0">
  <MessageIdentifier>MSG-BAD-NUM</MessageIdentifier>
  <TrainWeight>NaN</TrainWeight>
  <TrainLength>-10</TrainLength>
  <WagonData>
    <WagonNumberFreight>31804950001` + string(cd1) + `</WagonNumberFreight>
    <WagonWeight>abc</WagonWeight>
    <WagonLengthDM>-0.5</WagonLengthDM>
  </WagonData>
</TrainCompositionMessage>`
	doc, err := Parse([]byte(xmlIn))
	if err != nil {
		t.Fatalf("unexpected hard error: %v", err)
	}
	if doc.OK {
		t.Fatalf("expected doc.OK == false on invalid/negative measures")
	}
	invalidCount, negCount := 0, 0
	for _, f := range doc.Findings {
		switch f.Code {
		case "INVALID_NUMERIC_VALUE":
			invalidCount++
		case "NEGATIVE_MEASURE":
			negCount++
		}
	}
	if invalidCount != 2 || negCount != 2 {
		t.Fatalf("expected 2 INVALID_NUMERIC_VALUE and 2 NEGATIVE_MEASURE findings, got invalid=%d neg=%d findings=%+v", invalidCount, negCount, doc.Findings)
	}
}

func TestPHIFirewallCustomSepAndNamespaces(t *testing.T) {
	for _, p := range []string{
		"ISA|00|          |00|          |ZZ|S|ZZ|R|260410|1200|U|00501|000000001|0|P|^~ST|837|0001~",
		`<fhir:Patient><fhir:name>Jane</fhir:name></fhir:Patient>`,
		`<TrainCompositionMessage><hl7:patientName>Jane Doe</hl7:patientName></TrainCompositionMessage>`,
	} {
		if err := EnforceNonPHI([]byte(p)); !errors.Is(err, ErrPHIProhibited) {
			t.Errorf("expected ErrPHIProhibited for %q, got %v", p, err)
		}
	}
}

func TestSchemaVersionBareWagonsAndDateTimes(t *testing.T) {
	cd1, _ := evn.ComputeCheckDigit("31804950001")
	cd2, _ := evn.ComputeCheckDigit("31804950002")
	xmlIn := `<?xml version="1.0" encoding="UTF-8"?>
<TrainCompositionMessage schemaVersion="4.0">
  <MessageIdentifier version="1.0">MSG-1</MessageIdentifier>
  <MessageDateTime>2026-04-10T09:00:00</MessageDateTime>
  <TrainWeight>12.9</TrainWeight>
  <WagonNumberFreight>31804950001` + string(cd1) + `</WagonNumberFreight>
  <WagonNumberFreight>31804950002` + string(cd2) + `</WagonNumberFreight>
</TrainCompositionMessage>`
	doc, err := Parse([]byte(xmlIn))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.SchemaVersion != "4.0" {
		t.Fatalf("child version overwrote root schemaVersion: %q", doc.SchemaVersion)
	}
	if len(doc.Wagons) != 2 {
		t.Fatalf("expected 2 bare wagons, got %d: %+v", len(doc.Wagons), doc.Wagons)
	}
	hasNaive, hasBadNum := false, false
	for _, f := range doc.Findings {
		if f.Code == "NAIVE_DATETIME" {
			hasNaive = true
		}
		if f.Code == "INVALID_NUMERIC_VALUE" {
			hasBadNum = true
		}
	}
	if !hasNaive || !hasBadNum {
		t.Fatalf("expected NAIVE_DATETIME and INVALID_NUMERIC_VALUE findings, got %+v", doc.Findings)
	}
}

func FuzzParseTELTSI(f *testing.F) {
	f.Add([]byte(validTrainCompXML()))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}
