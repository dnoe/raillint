package redact

import (
	"strings"
	"testing"

	"github.com/dnoe/raillint/pkg/clm"
	"github.com/dnoe/raillint/pkg/railx12"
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
	if len(x12Out) != len(x12In) {
		t.Fatalf("expected byte-preserving X12 redaction: %d != %d", len(x12Out), len(x12In))
	}
}

func TestRedactSingleLineX12AndCustomDelimiters(t *testing.T) {
	single := "ISA*00*          *00*          *ZZ*SHIPPER1       *ZZ*BNSF           *260410*1200*U*00401*000000123*0*P*:~" +
		"GS*SR*SHIPPER1*BNSF*20260410*1200*123*X*004010~" +
		"ST*404*0001~" +
		"N1*SH*ACME CORP*92*CUST9988~" +
		"N2*ATTN LOGISTICS~" +
		"N3*742 EVERGREEN TERRACE~" +
		"N4*SPRINGFIELD*IL*62704*US~" +
		"PER*IC*JANE DOE*TE*3125550199*EM*jane@acme.example~" +
		"F9*1234*CHICAGO*IL*US*XX*ALTCTY**380000~" +
		"D9*5678*DENVER*CO*US*YY*ALTDST**744300~" +
		"M7*SEAL778899*BOLT4455~" +
		"L1*1*FREIGHT*2500*125000*500*125500~" +
		"L3*180000*G*2500*1*125000*500*125500~" +
		"SE*12*0001~GE*1*123~IEA*1*000000123~"
	out := Payload([]byte(single))
	if len(out) != len(single) {
		t.Fatalf("single-line X12 length mismatch: %d != %d", len(out), len(single))
	}
	for _, leak := range []string{"ACME CORP", "CUST9988", "LOGISTICS", "EVERGREEN", "SPRINGFIELD", "62704", "JANE DOE", "3125550199", "jane@acme.example", "CHICAGO", "DENVER", "SEAL778899", "BOLT4455", "125000", "125500"} {
		if strings.Contains(out, leak) {
			t.Errorf("single-line X12 leaked %q in: %s", leak, out)
		}
	}
	// Preserve SPLC and qualifiers
	for _, keep := range []string{"*SH*", "*380000~", "*744300~", "IL", "CO"} {
		if !strings.Contains(out, keep) {
			t.Errorf("expected structural token %q preserved in: %s", keep, out)
		}
	}
	doc, err := railx12.Parse([]byte(out))
	if err != nil || !doc.OK {
		t.Fatalf("redacted X12 should still parse cleanly: ok=%v err=%v findings=%+v", doc.OK, err, doc.Findings)
	}

	// Custom element/segment delimiters (| and ^)
	custom := strings.ReplaceAll(strings.ReplaceAll(single, "*", "|"), "~", "^")
	cOut := Payload([]byte(custom))
	if len(cOut) != len(custom) || strings.Contains(cOut, "ACME CORP") || strings.Contains(cOut, "SEAL778899") {
		t.Fatalf("custom-delimiter X12 redaction failed: %s", cOut)
	}
}

func TestRedactCLMDefaultAndGenericLayouts(t *testing.T) {
	// Classic B-layout batch (default 4-line preset + trailing patron code)
	bLines := []string{
		"BBNSF742108YL2604010800CCHICAGO  IL380000BNSFQLACHICHG   DENVER   CO744300PATRON",
		"BBNSF742108ZE2604021200CCHICAGO  IL380000BNSFQLACHICHG   DENVER   CO744300      ",
	}
	bIn := strings.Join(bLines, "\n")
	bOut := Payload([]byte(bIn))
	if len(bOut) != len(bIn) {
		t.Fatalf("CLM B-layout length mismatch: %d != %d", len(bOut), len(bIn))
	}
	if strings.Contains(bOut, "CHICAGO") || strings.Contains(bOut, "DENVER") || strings.Contains(bOut, "PATRON") {
		t.Fatalf("CLM B-layout leaked city/patron: %s", bOut)
	}
	if !strings.Contains(bOut, "BBNSF742108YL2604010800C") || !strings.Contains(bOut, "IL380000") || !strings.Contains(bOut, "CO744300") {
		t.Fatalf("CLM B-layout corrupted non-PII fields: %s", bOut)
	}
	if _, err := clm.Parse([]byte(bOut), clm.ParseOptions{}); err != nil {
		t.Fatalf("redacted CLM B-layout should still parse: %v", err)
	}

	// Generic 80-byte layout (no B/D lead byte)
	gIn := "BNSF742108YL2604010800CCHICAGO  IL380000BNSFQLACHICHG   DENVER   CO744300MYPATR "
	gOut := Payload([]byte(gIn))
	if len(gOut) != len(gIn) {
		t.Fatalf("CLM 80-layout length mismatch: %d != %d", len(gOut), len(gIn))
	}
	if strings.Contains(gOut, "CHICAGO") || strings.Contains(gOut, "DENVER") || strings.Contains(gOut, "MYPATR") {
		t.Fatalf("CLM 80-layout leaked city/patron: %s", gOut)
	}
	if !strings.Contains(gOut, "BNSF742108YL2604010800C") || !strings.Contains(gOut, "IL380000") {
		t.Fatalf("CLM 80-layout corrupted non-PII fields: %s", gOut)
	}
}

func TestRedactBOMNamespacesCDATANestedAndX12Refs(t *testing.T) {
	// UTF-8 BOM + namespaced nested XML + CDATA + ConsignmentOrderNumber/Sender/Recipient
	xmlIn := "\xef\xbb\xbf<taf:ConsignmentOrderMessage xmlns:taf=\"urn:taf\"><taf:Sender>2180</taf:Sender><taf:Recipient>2187</taf:Recipient><taf:Consignor><taf:Name>Secret GmbH</taf:Name></taf:Consignor><taf:ConsigneeName><![CDATA[Hidden AG]]></taf:ConsigneeName><taf:ConsignmentOrderNumber>ECN-999111</taf:ConsignmentOrderNumber></taf:ConsignmentOrderMessage>"
	xmlOut := Payload([]byte(xmlIn))
	if len(xmlOut) != len(xmlIn) {
		t.Fatalf("BOM XML length mismatch: %d != %d", len(xmlOut), len(xmlIn))
	}
	for _, leak := range []string{"Secret", "Hidden", "2180", "2187", "ECN-999111"} {
		if strings.Contains(xmlOut, leak) {
			t.Errorf("BOM XML leaked %q in: %s", leak, xmlOut)
		}
	}
	if !strings.Contains(xmlOut, "<![CDATA[XXXXXX XX]]>") {
		t.Errorf("expected CDATA delimiters preserved with masked inner text: %s", xmlOut)
	}

	// UTF-8 BOM + X12 with F906 alt city, N9, REF, K1, BX05
	x12In := "\xef\xbb\xbfISA*00*          *00*          *ZZ*S*ZZ*R*260410*1200*U*00401*000000001*0*P*:~" +
		"GS*SR*S*R*20260410*1200*1*X*004010~ST*404*0001~" +
		"BX*00*R*PP*BOL999*BNSF*L*B~" +
		"F9**CHICAGO*IL***ALTCITY**380000~" +
		"N9*BM*SECRETREF*FREETEXT~" +
		"K1*CONFIDENTIAL NOTE~" +
		"SE*5*0001~GE*1*1~IEA*1*000000001~"
	x12Out := Payload([]byte(x12In))
	if len(x12Out) != len(x12In) {
		t.Fatalf("BOM X12 length mismatch: %d != %d", len(x12Out), len(x12In))
	}
	for _, leak := range []string{"CHICAGO", "ALTCITY", "BOL999", "SECRETREF", "FREETEXT", "CONFIDENTIAL"} {
		if strings.Contains(x12Out, leak) {
			t.Errorf("BOM X12 leaked %q in: %s", leak, x12Out)
		}
	}
	if !strings.Contains(x12Out, "*IL*") || !strings.Contains(x12Out, "*380000~") {
		t.Errorf("expected F903 State and F908 SPLC preserved: %s", x12Out)
	}
}
