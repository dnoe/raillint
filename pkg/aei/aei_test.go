package aei

import (
	"errors"
	"strings"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	orig := Tag{
		EquipmentGroup:   19,
		TagType:          1,
		EquipmentInitial: "BNSF",
		EquipmentNumber:  742108,
		Side:             "Right",
		LengthDM:         1850, // tests high 3 bits of split length field (>= 512)
		AxleCount:        19,   // tests 5-bit split axle field (> 16)
		BearingType:      1,
		PlatformID:       2,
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
		t.Fatalf("expected valid checksum for %s: %+v", hexStr, got)
	}
	if got.EquipmentID != "BNSF742108" || got.Side != "Right" || got.LengthDM != 1850 || got.LengthMM != 185000 || got.AxleCount != 19 || got.PlatformID != 2 || got.DataFormatCode != 51 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	// Preserve explicit DataFormatCode == 0
	origZero := orig
	origZero.DataFormatCode = 0
	hz, err := EncodeHex(origZero)
	if err != nil {
		t.Fatalf("EncodeHex zero format: %v", err)
	}
	gz, err := DecodeHex(hz)
	if err != nil || !gz.ChecksumValid || gz.DataFormatCode != 0 {
		t.Fatalf("expected preserved DataFormatCode=0: %+v err=%v", gz, err)
	}
}

func TestDecodeRealAARS918HardwareVector(t *testing.T) {
	// Real hardware AAR S-918 tag: IOCC 3088, 4 axles, 106 dm, Right, Roller bearing, format 0x33 (51)
	got, err := DecodeHex("9EA488C030426A179000000000000331")
	if err != nil {
		t.Fatalf("DecodeHex: %v", err)
	}
	if !got.ChecksumValid {
		t.Fatalf("expected valid dual 2-bit checksums, got %+v", got)
	}
	if got.EquipmentID != "IOCC3088" || got.AxleCount != 4 || got.LengthDM != 106 || got.Side != "Right" || got.BearingType != 1 || got.DataFormatCode != 51 {
		t.Fatalf("hardware vector mismatch: %+v", got)
	}
	if got.ReservedFrameMarker != 3 || got.FrameMarker != 1 {
		t.Fatalf("unexpected frame markers: res=%d fm=%d", got.ReservedFrameMarker, got.FrameMarker)
	}
}

func TestDecodeInvalidInitialRejected(t *testing.T) {
	// initCode with c0 = 26 (out of range for A-Z)
	badCode := uint64(26) * 27 * 27 * 27
	b := make([]byte, 16)
	setBits(b, 0, 5, 19)
	setBits(b, 7, 19, badCode)
	hexStr := strings.ToUpper(encodeBytes(b))
	if _, err := DecodeHex(hexStr); !errors.Is(err, ErrInvalidInitial) {
		t.Fatalf("expected ErrInvalidInitial for c0=26, got %v", err)
	}
}

func encodeBytes(b []byte) string {
	const digits = "0123456789ABCDEF"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0F]
	}
	return string(out)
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

	// BAD_TAG must fail
	badTag := "AEM SITE01 2026-04-10T12:00:00Z N -0.5 TRK1\nCAR GATX 88123 4 L BAD_TAG\nSUM AXLES=4 CARS=1\n"
	repBT, _ := ParseConsist([]byte(badTag))
	if repBT.OK || repBT.SpeedDMPH != -5 {
		t.Fatalf("expected BAD_TAG fail and SpeedDMPH=-5, got %+v", repBT)
	}

	// SUM AXLES=0 CARS=0 on non-empty consist must fail
	zeroSum := "AEM SITE01 2026-04-10T12:00:00Z N 12.0 TRK1\nCAR GATX 88123 4 L\nSUM AXLES=0 CARS=0\n"
	repZS, _ := ParseConsist([]byte(zeroSum))
	if repZS.OK {
		t.Fatalf("expected SUM AXLES=0 CARS=0 mismatch failure, got %+v", repZS)
	}

	// Positional SUM 0 10 records ReportedAxles=0 and ReportedCars=10
	posZero := "AEM SITE01 2026-04-10T12:00:00Z N 12.0 TRK1\nCAR GATX 88123 4 L\nSUM 0 10\n"
	repPZ, _ := ParseConsist([]byte(posZero))
	if repPZ.ReportedAxles != 0 || repPZ.ReportedCars != 10 || repPZ.OK {
		t.Fatalf("expected ReportedAxles=0 ReportedCars=10 ok=false, got %+v", repPZ)
	}

	// Space-delimited consist with embedded comma in header track/note must not collapse fields
	mixed := "AEM SITE01,A 2026-04-10T12:00:00Z N 15.0 TRK1\nCAR GATX 88123 4 L\nSUM AXLES=4 CARS=1\n"
	repMix, _ := ParseConsist([]byte(mixed))
	if !repMix.OK || repMix.SiteID != "SITE01,A" || repMix.ComputedAxles != 4 {
		t.Fatalf("mixed delimiter broke consist parsing: %+v", repMix)
	}

	// RawHex cross-check detects equipment mismatch
	rawHex, _ := EncodeHex(Tag{EquipmentGroup: 19, EquipmentInitial: "UP", EquipmentNumber: 99999, LengthDM: 165, AxleCount: 4})
	mismatchHex := "AEM SITE01 2026-04-10T12:00:00Z N 20.0 TRK1\nCAR GATX 88123 4 L " + rawHex + "\nSUM AXLES=4 CARS=1\n"
	repMH, _ := ParseConsist([]byte(mismatchHex))
	if repMH.OK {
		t.Fatalf("expected RAW_TAG_EQUIP_MISMATCH failure, got %+v", repMH)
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
