// Package evn parses and validates UIC 12-digit European Vehicle Numbers (EVN)
// per public EU ERA TSI OPE Appendix P rules using exact Luhn mod-10 check digits.
package evn

import (
	"errors"
	"fmt"
	"strings"
)

var (
	ErrInvalidLength = errors.New("EVN must contain exactly 12 digits (11 digits + check digit)")
	ErrInvalidPrefix = errors.New("EVN prefix must contain exactly 11 digits")
	ErrBadCheckDigit = errors.New("EVN Luhn check digit mismatch")
)

var countryCodes = map[string]string{
	"41": "Albania (AL)",
	"42": "Japan (JP)",
	"43": "GySEV (HU/AT)",
	"44": "Bosnia and Herzegovina (BA)",
	"49": "Bosnia and Herzegovina (BA)",
	"50": "Bosnia and Herzegovina (BA)",
	"51": "Poland (PL)",
	"52": "Bulgaria (BG)",
	"53": "Romania (RO)",
	"54": "Czechia (CZ)",
	"55": "Hungary (HU)",
	"56": "Slovakia (SK)",
	"62": "Montenegro (ME)",
	"65": "North Macedonia (MK)",
	"68": "Afghanistan (AF) / historical AAE",
	"70": "United Kingdom (GB)",
	"71": "Spain (ES)",
	"72": "Serbia (RS)",
	"73": "Greece (GR)",
	"74": "Sweden (SE)",
	"75": "Turkey (TR)",
	"76": "Norway (NO)",
	"78": "Croatia (HR)",
	"79": "Slovenia (SI)",
	"80": "Germany (DE)",
	"81": "Austria (AT)",
	"82": "Luxembourg (LU)",
	"83": "Italy (IT)",
	"84": "Netherlands (NL)",
	"85": "Switzerland (CH)",
	"86": "Denmark (DK)",
	"87": "France (FR)",
	"88": "Belgium (BE)",
	"90": "Egypt (EG)",
	"91": "Tunisia (TN)",
	"92": "Algeria (DZ)",
	"93": "Morocco (MA)",
	"94": "Portugal (PT)",
	"95": "Israel (IL)",
	"96": "Iran (IR)",
	"97": "Syria (SY)",
	"98": "Lebanon (LB)",
	"99": "Iraq (IQ)",
	"10": "Finland (FI)",
	"20": "Russia (RU)",
	"21": "Belarus (BY)",
	"22": "Ukraine (UA)",
	"24": "Lithuania (LT)",
	"25": "Latvia (LV)",
	"26": "Estonia (EE)",
	"27": "Kazakhstan (KZ)",
	"28": "Georgia (GE)",
	"29": "Uzbekistan (UZ)",
}

var interoperabilityRegimes = map[string]string{
	"01": "Fixed-gauge TEN freight wagon (former RIV, pooled)",
	"02": "Variable-gauge TEN freight wagon (pooled)",
	"11": "Fixed-gauge TEN freight wagon (former RIV, non-pooled)",
	"21": "Fixed-gauge freight wagon (non-TEN)",
	"22": "Variable-gauge freight wagon (non-TEN)",
	"31": "Fixed-gauge TEN freight wagon (bogie, RIV/TEN)",
	"32": "Variable-gauge TEN freight wagon (bogie)",
	"33": "Fixed-gauge TEN freight wagon (bogie, private)",
	"37": "Fixed-gauge TEN freight wagon (multi-country bilateral)",
	"41": "Fixed-gauge non-TEN freight wagon (domestic)",
	"43": "Fixed-gauge non-TEN freight wagon (domestic, private)",
	"81": "Fixed-gauge freight wagon (special)",
	"83": "Fixed-gauge freight wagon (special, private)",
	"90": "Traction unit / miscellaneous",
	"91": "Electric locomotive",
	"92": "Diesel locomotive",
	"93": "High-speed electric multiple unit",
	"94": "Electric multiple unit",
	"95": "Diesel multiple unit",
	"96": "Specialized trailer",
	"97": "Shunting electric locomotive",
	"98": "Shunting diesel locomotive",
	"99": "Special vehicle (OTM)",
}

var freightWagonClasses = map[byte]string{
	'0': "T — Covered wagon with opening roof",
	'1': "G — Ordinary covered wagon",
	'2': "H — Special covered wagon",
	'3': "K/R — Ordinary flat wagon",
	'4': "L/S — Special flat wagon (intermodal/container)",
	'5': "E — Ordinary open high-sided wagon",
	'6': "F — Special open high-sided wagon (hopper/self-discharging)",
	'7': "Z — Tank wagon",
	'8': "I — Refrigerated wagon",
	'9': "U — Special wagon (silo/heavy-duty)",
}

// EVN holds decoded European Vehicle Number fields.
type EVN struct {
	Normalized           string `json:"normalized"`
	Formatted            string `json:"formatted"`
	Valid                bool   `json:"valid"`
	CheckDigitProvided   string `json:"check_digit_provided"`
	CheckDigitExpected   string `json:"check_digit_expected"`
	InteroperabilityCode string `json:"interoperability_code"`
	InteroperabilityDesc string `json:"interoperability_desc"`
	CountryCode          string `json:"country_code"`
	CountryName          string `json:"country_name"`
	WagonClassDigit      string `json:"wagon_class_digit"`
	WagonClassDesc       string `json:"wagon_class_desc"`
	TechnicalBlock       string `json:"technical_block"`
	SerialNumber         string `json:"serial_number"`
	Error                string `json:"error,omitempty"`
}

// Normalize strips spaces, hyphens, dots, and underscores from an EVN input string.
func Normalize(raw string) string {
	return strings.NewReplacer(" ", "", "-", "", ".", "", "_", "", "\t", "").Replace(strings.TrimSpace(raw))
}

// ComputeCheckDigit calculates the UIC Luhn mod-10 check digit for an 11-digit EVN prefix.
func ComputeCheckDigit(prefix11 string) (byte, error) {
	p := Normalize(prefix11)
	if len(p) != 11 {
		return 0, ErrInvalidPrefix
	}
	sum := 0
	for i := 0; i < 11; i++ {
		c := p[i]
		if c < '0' || c > '9' {
			return 0, ErrInvalidPrefix
		}
		d := int(c - '0')
		if i%2 == 0 { // 1-indexed odd positions weighted x2
			d *= 2
		}
		sum += d/10 + d%10
	}
	check := (10 - (sum % 10)) % 10
	return byte('0' + check), nil
}

// Parse validates and decodes a 12-digit UIC European Vehicle Number.
func Parse(raw string) (EVN, error) {
	norm := Normalize(raw)
	if len(norm) != 12 {
		return EVN{Normalized: norm, Valid: false, Error: ErrInvalidLength.Error()}, ErrInvalidLength
	}
	for i := 0; i < 12; i++ {
		if norm[i] < '0' || norm[i] > '9' {
			return EVN{Normalized: norm, Valid: false, Error: ErrInvalidLength.Error()}, ErrInvalidLength
		}
	}
	expected, err := ComputeCheckDigit(norm[:11])
	if err != nil {
		return EVN{Normalized: norm, Valid: false, Error: err.Error()}, err
	}
	regime := norm[0:2]
	country := norm[2:4]
	wagonDigit := norm[4]
	techBlock := norm[4:8]
	serial := norm[8:11]
	provided := norm[11]

	regimeDesc := interoperabilityRegimes[regime]
	if regimeDesc == "" {
		regimeDesc = fmt.Sprintf("Regime code %s (see ERA TSI OPE Appendix P)", regime)
	}
	countryName := countryCodes[country]
	if countryName == "" {
		countryName = fmt.Sprintf("UIC country code %s", country)
	}
	wagonDesc := freightWagonClasses[wagonDigit]
	if strings.HasPrefix(regime, "9") {
		wagonDesc = "Traction / coaching / special vehicle category"
	}
	formatted := fmt.Sprintf("%s %s %s %s-%c", regime, country, techBlock, serial, provided)
	out := EVN{
		Normalized:           norm,
		Formatted:            formatted,
		Valid:                provided == expected,
		CheckDigitProvided:   string(provided),
		CheckDigitExpected:   string(expected),
		InteroperabilityCode: regime,
		InteroperabilityDesc: regimeDesc,
		CountryCode:          country,
		CountryName:          countryName,
		WagonClassDigit:      string(wagonDigit),
		WagonClassDesc:       wagonDesc,
		TechnicalBlock:       techBlock,
		SerialNumber:         serial,
	}
	if !out.Valid {
		out.Error = fmt.Sprintf("%s: got %c, expected %c", ErrBadCheckDigit.Error(), provided, expected)
		return out, ErrBadCheckDigit
	}
	return out, nil
}
