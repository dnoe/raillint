// Package teltsi parses and validates EU Telematics TSI (Regulation (EU) 2026/253, v4.0)
// and TAF TSI XML freight rail messages, including EU eFTI (July 9, 2027) readiness audits.
package teltsi

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
)

const (
	MaxPayloadBytes = 16 << 20
	MaxNestingDepth = 48
	MaxXMLTokens    = 250_000
	MaxXMLAttrs     = 64
)

var (
	ErrOversized      = errors.New("TEL TSI XML payload exceeds 16 MiB limit")
	ErrXXEForbidden   = errors.New("ERR_XXE_FORBIDDEN: <!DOCTYPE or <!ENTITY declarations are rejected at byte 0")
	ErrInvalidControl = errors.New("TEL TSI XML payload contains invalid control byte")
	ErrDeepNesting    = errors.New("TEL TSI XML payload exceeds maximum nesting depth (48)")
	ErrTooComplex     = errors.New("TEL TSI XML payload exceeds token or attribute complexity limit")
	ErrEmptyPayload   = errors.New("TEL TSI XML payload is empty")
	ErrUnknownMessage = errors.New("unrecognized EU TEL TSI / TAF TSI XML root message")
)

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// containsFoldASCII performs a zero-allocation ASCII case-insensitive substring check.
func containsFoldASCII(haystack []byte, needleLower []byte) bool {
	n := len(needleLower)
	if n == 0 {
		return true
	}
	if len(haystack) < n {
		return false
	}
	first := needleLower[0]
	limit := len(haystack) - n
	for i := 0; i <= limit; i++ {
		if toLowerASCII(haystack[i]) != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			if toLowerASCII(haystack[i+j]) != needleLower[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

var (
	needleDoctype = []byte("<!doctype")
	needleEntity  = []byte("<!entity")
	needleDocWord = []byte("doctype")
	needleEntWord = []byte("entity")
)

func precheckBytes(raw []byte) ([]byte, error) {
	if len(raw) > MaxPayloadBytes {
		return nil, ErrOversized
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, ErrEmptyPayload
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return nil, fmt.Errorf("%w at offset %d", ErrInvalidControl, i)
		}
	}
	if containsFoldASCII(trimmed, needleDoctype) || containsFoldASCII(trimmed, needleEntity) {
		return nil, ErrXXEForbidden
	}
	return trimmed, nil
}

// InspectProlog enforces byte-0 XXE, DTD, ENTITY, control-byte, size, complexity, and nesting-depth firewalls.
func InspectProlog(raw []byte) (string, error) {
	trimmed, err := precheckBytes(raw)
	if err != nil {
		return "", err
	}
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	dec.Strict = true
	depth := 0
	tokens := 0
	root := ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("XML syntax error: %w", err)
		}
		tokens++
		if tokens > MaxXMLTokens {
			return "", ErrTooComplex
		}
		switch t := tok.(type) {
		case xml.Directive:
			if containsFoldASCII(t, needleDocWord) || containsFoldASCII(t, needleEntWord) {
				return "", ErrXXEForbidden
			}
		case xml.StartElement:
			if len(t.Attr) > MaxXMLAttrs {
				return "", ErrTooComplex
			}
			if root == "" {
				root = t.Name.Local
			}
			depth++
			if depth > MaxNestingDepth {
				return "", ErrDeepNesting
			}
		case xml.EndElement:
			if depth > 0 {
				depth--
			}
		}
	}
	if root == "" {
		return "", ErrUnknownMessage
	}
	return root, nil
}
