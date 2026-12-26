package redact

import (
	"strings"
	"testing"
)

func TestRedactXMLAndX12(t *testing.T) {
	xmlIn := `<ConsignmentOrderMessage><ConsignorName>Secret GmbH</ConsignorName><Consignee>Buyer AG</Consignee></ConsignmentOrderMessage>`
	xmlOut := Payload([]byte(xmlIn))
	if strings.Contains(xmlOut, "Secret") || strings.Contains(xmlOut, "Buyer") {
		t.Fatalf("XML PII leaked: %s", xmlOut)
	}
	if len(xmlOut) != len(xmlIn) {
		t.Fatalf("expected byte-preserving redaction: %d != %d", len(xmlOut), len(xmlIn))
	}

	x12In := "ISA*00*          *00*          *ZZ*S*ZZ*R*260410*1200*U*00401*000000001*0*P*:~\nN1*SH*ACME SHIPPER~\nL1*1*FRT*100*125000~\nL3*1000*G*1250*1*125000~"
	x12Out := Payload([]byte(x12In))
	if strings.Contains(x12Out, "ACME") || strings.Contains(x12Out, "125000") {
		t.Fatalf("X12 PII/rate leaked: %s", x12Out)
	}
}
