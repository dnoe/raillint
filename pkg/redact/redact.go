// Package redact performs byte-preserving PII and freight-rate redaction across
// CLM, Rail X12, and EU Telematics TSI XML payloads.
package redact

import (
	"regexp"
	"strings"
)

var (
	x12LineRe = regexp.MustCompile(`(?m)^(N1|N3|L1|L3|M7)(\*[^~\r\n]*)`)
	xmlTagRe  = regexp.MustCompile(`(?i)<(Consignor|ConsignorName|Consignee|ConsigneeName|FreightCharge|RateAmount)([^>]*)>([^<]*)</([^>]+)>`)
)

func maskPreserve(s string) string {
	b := []byte(s)
	for i := range b {
		c := b[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			b[i] = 'X'
		} else if c >= '0' && c <= '9' {
			b[i] = '9'
		}
	}
	return string(b)
}

// Payload redacts shipper/consignee names, addresses, seals, and freight rates
// while preserving structural length and delimiters for bug reproduction.
func Payload(raw []byte) string {
	s := string(raw)
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "<") {
		return xmlTagRe.ReplaceAllStringFunc(s, func(m string) string {
			sub := xmlTagRe.FindStringSubmatch(m)
			if len(sub) != 5 {
				return m
			}
			return "<" + sub[1] + sub[2] + ">" + maskPreserve(sub[3]) + "</" + sub[4] + ">"
		})
	}
	if strings.HasPrefix(trimmed, "ISA") {
		return x12LineRe.ReplaceAllStringFunc(s, func(m string) string {
			idx := strings.IndexByte(m, '*')
			if idx < 0 {
				return m
			}
			seg := m[:idx]
			parts := strings.Split(m[idx+1:], "*")
			switch seg {
			case "N1":
				if len(parts) > 1 {
					parts[1] = maskPreserve(parts[1])
				}
			case "N3":
				for i := range parts {
					parts[i] = maskPreserve(parts[i])
				}
			case "L1":
				if len(parts) > 3 {
					parts[3] = maskPreserve(parts[3])
				}
			case "L3":
				if len(parts) > 4 {
					parts[4] = maskPreserve(parts[4])
				}
			case "M7":
				for i := range parts {
					parts[i] = maskPreserve(parts[i])
				}
			}
			return seg + "*" + strings.Join(parts, "*")
		})
	}
	// CLM fixed-width fallback: redact city/dest-city columns only (keep equipment, sighting, timestamps, SPLC)
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		if len(ln) >= 66 {
			// Mask destination city & misc bytes conservatively
			chars := []byte(ln)
			for j := 74; j < len(chars) && j < 80; j++ {
				if chars[j] != ' ' && chars[j] != '\r' {
					chars[j] = 'X'
				}
			}
			lines[i] = string(chars)
		}
	}
	return strings.Join(lines, "\n")
}
