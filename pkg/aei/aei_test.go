package aei

import "testing"

func TestEncodeDecodeRoundTrip(t *testing.T) {
	orig := Tag{
		EquipmentGroup:   19,
		TagType:          1,
		EquipmentInitial: "BNSF",
		EquipmentNumber:  742108,
		Side:             "Right",
		LengthDM:         185,
		AxleCount:        4,
		BearingType:      1,
		PlatformID:       0,
		DataFormatCode:   51,
	}
	hexStr, err := EncodeHex(orig)
	if err != nil {
		t.Fatalf("EncodeHex: %v", err)
	}
	if len(hexStr) != 32 {
		t.Fatalf("expected 32 hex chars, got %d", len(hexStr))
	}
	got, err := DecodeHex(hexStr)
	if err != nil {
		t.Fatalf("DecodeHex: %v", err)
	}
	if !got.ChecksumValid {
		t.Fatalf("expected valid checksum for %s", hexStr)
	}
	if got.EquipmentID != "BNSF742108" || got.Side != "Right" || got.LengthDM != 185 || got.LengthMM != 18500 || got.AxleCount != 4 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestParseConsistAxleReconciliation(t *testing.T) {
	okRaw := "AEM SITE01 2026-04-10T12:00:00Z N 45.5 TRK1\nLOC BNSF 4201 6 R\nCAR GATX 88123 4 L LEN=165\nCAR UTLX 99001 4 R LEN=165\nEOT BNSF 99 0\nSUM AXLES=14 CARS=2\n"
	rep, err := ParseConsist([]byte(okRaw))
	if err != nil {
		t.Fatalf("ParseConsist: %v", err)
	}
	if !rep.OK || rep.SpeedDMPH != 455 || rep.ComputedAxles != 14 {
		t.Fatalf("unexpected consist report: %+v", rep)
	}

	badRaw := okRaw + "CAR NS 1234 4 L\n"
	repBad, _ := ParseConsist([]byte(badRaw))
	if repBad.OK {
		t.Fatalf("expected axle mismatch failure")
	}
}

func FuzzDecodeAEI(f *testing.F) {
	h, _ := EncodeHex(Tag{EquipmentGroup: 19, EquipmentInitial: "UP", EquipmentNumber: 12345, LengthDM: 170, AxleCount: 4})
	f.Add(h)
	f.Add("00000000000000000000000000000000")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = DecodeHex(s)
	})
}
