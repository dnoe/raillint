package evn

import "testing"

func TestEVNValidationAndCheckDigit(t *testing.T) {
	cd, err := ComputeCheckDigit("31804950001")
	if err != nil {
		t.Fatalf("ComputeCheckDigit: %v", err)
	}
	sample := "31 80 4950 001-" + string(cd)
	parsed, err := Parse(sample)
	if err != nil || !parsed.Valid {
		t.Fatalf("Parse(%q) failed: %v %+v", sample, err, parsed)
	}
	if parsed.CountryCode != "80" || parsed.WagonClassDigit != "4" {
		t.Fatalf("unexpected decoded EVN: %+v", parsed)
	}
	badDigit := byte('0' + ((cd - '0' + 1) % 10))
	bad, err := Parse("31804950001" + string(badDigit))
	if err == nil || bad.Valid {
		t.Fatalf("expected invalid check digit error, got %+v", bad)
	}
}

func FuzzParseEVN(f *testing.F) {
	cd, _ := ComputeCheckDigit("31804950001")
	f.Add("31804950001" + string(cd))
	f.Add("31 80 4950 001-0")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = Parse(s)
	})
}
