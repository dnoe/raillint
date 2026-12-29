// Package redact performs byte-preserving PII and freight-rate redaction across
// CLM, Rail X12, and EU Telematics TSI XML payloads.
package redact

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
)

var xmlTagFallbackRe = regexp.MustCompile(`(?i)<((?:[A-Za-z0-9_-]+:)?(?:Consignor|ConsignorName|Consignee|ConsigneeName|FreightCharge|RateAmount|ConsignmentOrderNumber|ECNNumber|Sender|Recipient))([^>]*)>([^<]*)</([^>]+)>`)

var sensitiveXMLElems = map[string]bool{
	"consignor":              true,
	"consignorname":          true,
	"consignee":              true,
	"consigneename":          true,
	"freightcharge":          true,
	"rateamount":             true,
	"consignmentordernumber": true,
	"ecnnumber":              true,
	"sender":                 true,
	"recipient":              true,
}

func maskPreserve(s string) string {
	b := []byte(s)
	maskPreserveBytes(b)
	return string(b)
}

func maskPreserveBytes(b []byte) {
	for i := range b {
		c := b[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			b[i] = 'X'
		} else if c >= '0' && c <= '9' {
			b[i] = '9'
		}
	}
}

// maskCharDataBytes masks alphanumeric characters inside an XML text slice while
// keeping <![CDATA[ and ]]> delimiters intact.
func maskCharDataBytes(buf []byte) {
	i := 0
	for i < len(buf) {
		if idx := bytes.Index(buf[i:], []byte("<![CDATA[")); idx >= 0 {
			maskPreserveBytes(buf[i : i+idx])
			cdataStart := i + idx + len("<![CDATA[")
			endRel := bytes.Index(buf[cdataStart:], []byte("]]>"))
			if endRel < 0 {
				maskPreserveBytes(buf[cdataStart:])
				return
			}
			maskPreserveBytes(buf[cdataStart : cdataStart+endRel])
			i = cdataStart + endRel + len("]]>")
			continue
		}
		maskPreserveBytes(buf[i:])
		return
	}
}

func redactXML(s string) string {
	buf := []byte(s)
	dec := xml.NewDecoder(bytes.NewReader(buf))
	dec.Strict = false
	var depth int
	var sensitiveDepth int
	prevOffset := int64(0)
	for {
		tok, err := dec.Token()
		curOffset := dec.InputOffset()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// Fall back to namespace-aware regex on truncated/malformed XML.
			return xmlTagFallbackRe.ReplaceAllStringFunc(s, func(m string) string {
				sub := xmlTagFallbackRe.FindStringSubmatch(m)
				if len(sub) != 5 {
					return m
				}
				return "<" + sub[1] + sub[2] + ">" + maskPreserve(sub[3]) + "</" + sub[4] + ">"
			})
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if sensitiveDepth == 0 && sensitiveXMLElems[strings.ToLower(t.Name.Local)] {
				sensitiveDepth = depth
			}
		case xml.CharData:
			if sensitiveDepth > 0 && prevOffset >= 0 && curOffset <= int64(len(buf)) && prevOffset < curOffset {
				maskCharDataBytes(buf[prevOffset:curOffset])
			}
		case xml.EndElement:
			if sensitiveDepth == depth {
				sensitiveDepth = 0
			}
			if depth > 0 {
				depth--
			}
		}
		prevOffset = curOffset
	}
	return string(buf)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isSegWS(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func redactX12Segment(seg string, elemSep byte) string {
	lead := 0
	for lead < len(seg) && isSegWS(seg[lead]) {
		lead++
	}
	trail := len(seg)
	for trail > lead && isSegWS(seg[trail-1]) {
		trail--
	}
	if lead >= trail {
		return seg
	}
	core := seg[lead:trail]
	parts := strings.Split(core, string(elemSep))
	if len(parts) < 2 {
		return seg
	}
	segID := strings.ToUpper(parts[0])
	elems := parts[1:]
	maskIdx := func(indices ...int) {
		for _, idx := range indices {
			if idx >= 0 && idx < len(elems) {
				elems[idx] = maskPreserve(elems[idx])
			}
		}
	}
	maskAll := func() {
		for i := range elems {
			elems[i] = maskPreserve(elems[i])
		}
	}
	switch segID {
	case "N1":
		maskIdx(1, 3)
	case "N2", "N3", "N4", "M7", "K1":
		maskAll()
	case "N9", "REF":
		maskIdx(1, 2)
	case "BX":
		maskIdx(3, 4)
	case "PER":
		maskIdx(1, 3, 5, 7)
	case "F9", "D9":
		// Mask station ID (0), City (1), fields (3, 4), and alternate City (5); preserve State (2) and SPLC (7).
		maskIdx(0, 1, 3, 4, 5)
	case "L1":
		maskIdx(2, 3, 4, 5)
	case "L3":
		maskIdx(2, 4, 5, 6)
	default:
		return seg
	}
	return seg[:lead] + parts[0] + string(elemSep) + strings.Join(elems, string(elemSep)) + seg[trail:]
}

func isAlphaNum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func redactX12(s string) string {
	isaPos := strings.Index(s, "ISA")
	if isaPos < 0 {
		return s
	}
	elemSep := byte('*')
	if isaPos+3 < len(s) && !isAlphaNum(s[isaPos+3]) && !isSegWS(s[isaPos+3]) {
		elemSep = s[isaPos+3]
	}
	segTerm := byte('~')
	if isaPos+105 < len(s) && !isAlphaNum(s[isaPos+105]) && !isSegWS(s[isaPos+105]) && s[isaPos+105] != elemSep {
		// Verify the candidate ISA header actually holds 16 elements before trusting byte 105.
		if strings.Count(s[isaPos:isaPos+105], string(elemSep)) == 16 {
			segTerm = s[isaPos+105]
		}
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:isaPos])
	body := s[isaPos:]
	start := 0
	for i := 0; i < len(body); i++ {
		if body[i] == segTerm {
			b.WriteString(redactX12Segment(body[start:i], elemSep))
			b.WriteByte(segTerm)
			start = i + 1
		}
	}
	if start < len(body) {
		b.WriteString(redactX12Segment(body[start:], elemSep))
	}
	return b.String()
}

// Payload redacts shipper/consignee names, addresses, seals, and freight rates
// while preserving structural length and delimiters for bug reproduction.
func Payload(raw []byte) string {
	s := string(raw)
	const utf8BOM = "\xef\xbb\xbf"
	bomPrefix := ""
	if strings.HasPrefix(s, utf8BOM) {
		bomPrefix = utf8BOM
		s = s[len(utf8BOM):]
	}
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "<") {
		return bomPrefix + redactXML(s)
	}
	if strings.HasPrefix(trimmed, "ISA") {
		return bomPrefix + redactX12(s)
	}
	// CLM fixed-width fallback: redact origin city, dest city, and trailing patron/misc columns
	// while preserving equipment mark/number, sighting code, timestamps, state, SPLC, SCAC, and train symbol.
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		lineNoCR := strings.TrimRight(ln, "\r")
		if len(lineNoCR) < 28 {
			continue
		}
		off := 0
		if (lineNoCR[0] == 'B' || lineNoCR[0] == 'D') && len(lineNoCR) >= 24 && isAllDigits(strings.TrimSpace(lineNoCR[5:11])) {
			off = 1
		}
		chars := []byte(lineNoCR)
		maskRange := func(lo, hi int) {
			if lo < 0 {
				lo = 0
			}
			if hi > len(chars) {
				hi = len(chars)
			}
			if lo < hi {
				maskPreserveBytes(chars[lo:hi])
			}
		}
		maskRange(off+23, off+32) // origin city
		maskRange(off+56, off+65) // destination city
		maskRange(off+73, len(chars))
		crSuffix := ln[len(lineNoCR):]
		lines[i] = string(chars) + crSuffix
	}
	return bomPrefix + strings.Join(lines, "\n")
}
