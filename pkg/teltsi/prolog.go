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
)

var (
	ErrOversized      = errors.New("TEL TSI XML payload exceeds 16 MiB limit")
	ErrXXEForbidden   = errors.New("ERR_XXE_FORBIDDEN: <!DOCTYPE or <!ENTITY declarations are rejected at byte 0")
	ErrInvalidControl = errors.New("TEL TSI XML payload contains invalid control byte")
	ErrDeepNesting    = errors.New("TEL TSI XML payload exceeds maximum nesting depth (48)")
	ErrEmptyPayload   = errors.New("TEL TSI XML payload is empty")
	ErrUnknownMessage = errors.New("unrecognized EU TEL TSI / TAF TSI XML root message")
)

// InspectProlog enforces byte-0 XXE, DTD, ENTITY, control-byte, size, and nesting-depth firewalls.
func InspectProlog(raw []byte) (string, error) {
	if len(raw) > MaxPayloadBytes {
		return "", ErrOversized
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return "", ErrEmptyPayload
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return "", fmt.Errorf("%w at offset %d", ErrInvalidControl, i)
		}
	}
	lower := bytes.ToLower(trimmed)
	if bytes.Contains(lower, []byte("<!doctype")) || bytes.Contains(lower, []byte("<!entity")) {
		return "", ErrXXEForbidden
	}
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	dec.Strict = true
	depth := 0
	root := ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("XML syntax error: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			dl := bytes.ToLower(t)
			if bytes.Contains(dl, []byte("doctype")) || bytes.Contains(dl, []byte("entity")) {
				return "", ErrXXEForbidden
			}
		case xml.StartElement:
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
