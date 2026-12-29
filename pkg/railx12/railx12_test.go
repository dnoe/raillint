package railx12

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func sample404() string {
	return "ISA*00*          *00*          *ZZ*SHIPPER1       *ZZ*BNSF           *260410*1200*U*00401*000000123*0*P*:~\n" +
		"GS*SR*SHIPPER1*BNSF*20260410*1200*123*X*004010~\n" +
		"ST*404*0001~\n" +
		"BX*00*R*PP*BOL12345*BNSF*L*B~\n" +
		"N7*BNSF*742108*180000*N*60000******RR****5000~\n" +
		"M7*SEAL12345~\n" +
		"F9**CHICAGO*IL*****380000~\n" +
		"D9**DENVER*CO*****744300~\n" +
		"R2*BNSF*S*CHICG~\n" +
		"N1*SH*ACME GRAIN CO~\n" +
		"L5*1*WHEAT*0113710~\n" +
		"SE*10*0001~\n" +
		"GE*1*123~\n" +
		"IEA*1*000000123~"
}

func TestParseAndAck404(t *testing.T) {
	doc, err := Parse([]byte(sample404()))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !doc.OK || len(doc.TransactionSets) != 1 {
		t.Fatalf("expected valid 404, got ok=%v findings=%+v", doc.OK, doc.Findings)
	}
	ts := doc.TransactionSets[0]
	if ts.SetID != "404" || len(ts.Equipment) != 1 || ts.Equipment[0].EquipmentID != "BNSF742108" {
		t.Fatalf("unexpected equipment: %+v", ts)
	}
	eq := ts.Equipment[0]
	if eq.NetLbs != 180000 || eq.TareLbs != 60000 || eq.LengthIn != 600 || eq.LengthFFFII != "5000" {
		t.Fatalf("unexpected N7 mapping: %+v", eq)
	}
	if len(ts.Locations) != 2 || ts.Locations[0].SPLC != "380000" || ts.Locations[1].SPLC != "744300" {
		t.Fatalf("expected F908/D908 SPLC, got %+v", ts.Locations)
	}
	ack997, err := SynthesizeAck(doc, "997", time.Date(2026, 4, 10, 12, 1, 0, 0, time.UTC))
	if err != nil || !strings.Contains(ack997, "AK5*A~") || !strings.Contains(ack997, "ST*997*0001~") || !strings.Contains(ack997, "*U*00401*") {
		t.Fatalf("unexpected 997 ack: err=%v body=%s", err, ack997)
	}
	ack999, err := SynthesizeAck(doc, "999", time.Date(2026, 4, 10, 12, 1, 0, 0, time.UTC))
	if err != nil || !strings.Contains(ack999, "IK5*A~") || !strings.Contains(ack999, "ST*999*0001") || !strings.Contains(ack999, "*^*00501*") {
		t.Fatalf("unexpected 999 ack: err=%v body=%s", err, ack999)
	}
}

func TestN7QualifiersR4AndF906Ignored(t *testing.T) {
	raw := "ISA*00*          *00*          *ZZ*S1             *ZZ*R1             *260410*1200*U*00401*000000009*0*P*:~" +
		"GS*SR*S1*R1*20260410*1200*9*X*004010~" +
		"ST*404*0001~" +
		"N7*UP*12345*240000*G*60000**500*3200***RR****5006~" +
		"F9**CHICAGO*IL***ALTJUNCT**380000~" +
		"D9**DENVER*CO***ALTDEST**744300~" +
		"R4*R*UN*USCHI*CHICAGO*IL~" +
		"R4*O*SL*380000*CHICAGO*IL~" +
		"SE*6*0001~GE*1*9~IEA*1*000000009~"
	doc, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	eq := doc.TransactionSets[0].Equipment[0]
	if eq.GrossLbs != 240000 || eq.TareLbs != 60000 || eq.DunnageLbs != 500 || eq.Volume != 3200 || eq.LengthIn != 606 {
		t.Fatalf("unexpected N7 fields: %+v", eq)
	}
	locs := doc.TransactionSets[0].Locations
	if locs[0].SPLC != "380000" || locs[1].SPLC != "744300" {
		t.Fatalf("F9/D9 SPLC mismatch: %+v", locs)
	}
	if locs[2].SPLC != "" || locs[2].LocationQual != "UN" || locs[2].LocationCode != "USCHI" {
		t.Fatalf("R4 UN/LOCODE should not map as SPLC: %+v", locs[2])
	}
	if locs[3].SPLC != "380000" {
		t.Fatalf("R4 SL should map as SPLC: %+v", locs[3])
	}
}

func TestMultiSTAndMultiGSAckAndCustomDelimiters(t *testing.T) {
	// 2 ST sets under 2 GS groups; first ST is valid, second ST has bad SE01 count.
	raw := "ISA|00|          |00|          |ZZ|SHIP|BAD       |ZZ|BNSF|INJ       |260410|1200|U|00401|000000042|0|P|^!" +
		"GS|SR|SHIPPER|BNSF|20260410|1200|10|X|004010!" +
		"ST|404|0001!" +
		"BX|00|R|PP|BOL1|BNSF|L|B!" +
		"SE|3|0001!" +
		"GE|1|10!" +
		"GS|IR|SHIPPER|BNSF|20260410|1200|20|X|004010!" +
		"ST|410|0002!" +
		"L1|1|FREIGHT|100|125000!" +
		"L3|180000|G|1250.00|1|125000!" +
		"SE|99|0002!" +
		"GE|1|20!" +
		"IEA|2|000000042!"
	doc, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.OK {
		t.Fatalf("expected doc.OK=false due to SE01 mismatch in set 0002")
	}
	for _, f := range doc.Findings {
		if f.Code == "GS_GE_CONTROL_MISMATCH" {
			t.Fatalf("unexpected false GS_GE_CONTROL_MISMATCH on multi-GS doc: %+v", doc.Findings)
		}
	}
	ack, err := SynthesizeAck(doc, "997", time.Date(2026, 4, 10, 12, 5, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("SynthesizeAck: %v", err)
	}
	if !strings.Contains(ack, "AK9|P|2|2|1!") {
		t.Fatalf("expected partial acceptance AK9|P|2|2|1!, got:\n%s", ack)
	}
	if !strings.Contains(ack, "AK2|404|0001!\nAK5|A!") {
		t.Fatalf("expected first ST accepted, got:\n%s", ack)
	}
	// SE is 4th segment inside ST*410*0002 (relative pos 4, not interchange-wide pos 9)
	if !strings.Contains(ack, "AK3|SE|4||8!") {
		t.Fatalf("expected relative AK302=4, got:\n%s", ack)
	}
	// Ensure custom delimiter '|' inside sender/receiver was sanitized
	if strings.Contains(ack, "SHIP|BAD") || strings.Contains(ack, "BNSF|INJ") {
		t.Fatalf("delimiter injection in ack:\n%s", ack)
	}
}

func TestInvalidDelimitersAndParseCents(t *testing.T) {
	// Duplicate elemSep == segTerm
	badDelim := "ISA*00*          *00*          *ZZ*S1             *ZZ*R1             *260410*1200*U*00401*000000001*0*P*:*"
	if _, err := Parse([]byte(badDelim)); !errors.Is(err, ErrInvalidDelimiters) {
		t.Fatalf("expected ErrInvalidDelimiters, got %v", err)
	}
	if c, ok := parseCents("-.50"); !ok || c != -50 {
		t.Fatalf("expected -.50 -> -50, got %d ok=%v", c, ok)
	}
	if _, ok := parseCents("1.239"); ok {
		t.Fatalf("expected >2 decimal digits rejected")
	}
}

func TestInvoice410ChargeMismatch(t *testing.T) {
	raw := "ISA*00*          *00*          *ZZ*BNSF           *ZZ*PAYER1         *260410*1200*U*00401*000000500*0*P*:~" +
		"GS*IR*BNSF*PAYER1*20260410*1200*500*X*004010~" +
		"ST*410*0001~" +
		"L1*1*FREIGHT*100*125000~" +
		"L3*180000*G*1250.00*1*99900~" +
		"SE*4*0001~GE*1*500~IEA*1*000000500~"
	doc, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.OK {
		t.Fatalf("expected INVOICE_TOTAL_MISMATCH error")
	}
}

func FuzzParseRailX12(f *testing.F) {
	f.Add([]byte(sample404()))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}
