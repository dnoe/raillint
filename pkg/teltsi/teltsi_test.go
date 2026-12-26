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

func FuzzParseTELTSI(f *testing.F) {
	f.Add([]byte(validTrainCompXML()))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}
