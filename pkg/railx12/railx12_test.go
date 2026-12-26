package railx12

import (
	"strings"
	"testing"
	"time"
)

func sample404() string {
	return "ISA*00*          *00*          *ZZ*SHIPPER1       *ZZ*BNSF           *260410*1200*U*00401*000000123*0*P*:~\n" +
		"GS*SR*SHIPPER1*BNSF*20260410*1200*123*X*004010~\n" +
		"ST*404*0001~\n" +
		"BX*00*R*PP*BOL12345*BNSF*L*B~\n" +
		"N7*BNSF*742108*180000*N****60000***RR****600~\n" +
		"M7*SEAL12345~\n" +
		"F9**CHICAGO*IL***380000~\n" +
		"D9**DENVER*CO***744300~\n" +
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
	ack997, err := SynthesizeAck(doc, "997", time.Date(2026, 4, 10, 12, 1, 0, 0, time.UTC))
	if err != nil || !strings.Contains(ack997, "AK5*A~") || !strings.Contains(ack997, "ST*997*0001~") {
		t.Fatalf("unexpected 997 ack: err=%v body=%s", err, ack997)
	}
	ack999, err := SynthesizeAck(doc, "999", time.Date(2026, 4, 10, 12, 1, 0, 0, time.UTC))
	if err != nil || !strings.Contains(ack999, "IK5*A~") || !strings.Contains(ack999, "ST*999*0001") {
		t.Fatalf("unexpected 999 ack: err=%v body=%s", err, ack999)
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
