// Package railx12 parses North American Rail ANSI X12 transaction sets
// (404 BOL, 417 Waybill Interchange, 410 Freight Invoice, 418 Advance Consist,
// and 322 Terminal/Intermodal Ramp Activity) and synthesizes 997/999 acks.
package railx12

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const MaxPayloadBytes = 16 << 20

var (
	ErrEmpty     = errors.New("X12 payload is empty")
	ErrOversized = errors.New("X12 payload exceeds 16 MiB limit")
	ErrNoISA     = errors.New("X12 payload must begin with an ISA interchange header (>= 106 bytes)")
)

var supportedSets = map[string]string{
	"404": "Rail Carrier Shipment Information (Bill of Lading)",
	"417": "Rail Carrier Waybill Interchange",
	"410": "Rail Carrier Freight Details and Invoice",
	"418": "Rail Advance Interchange Consist",
	"322": "Terminal Operations and Intermodal Ramp Activity",
	"997": "Functional Acknowledgment",
	"999": "Implementation Acknowledgment",
}

// Segment represents a raw tokenized X12 segment.
type Segment struct {
	ID       string   `json:"id"`
	Elements []string `json:"elements"`
	Position int      `json:"position"`
}

// Equipment summarizes an N7/W2 rail equipment record.
type Equipment struct {
	Initial     string   `json:"initial"`
	Number      string   `json:"number"`
	EquipmentID string   `json:"equipment_id"`
	GrossLbs    int64    `json:"gross_lbs,omitempty"`
	TareLbs     int64    `json:"tare_lbs,omitempty"`
	NetLbs      int64    `json:"net_lbs,omitempty"`
	LengthIn    int64    `json:"length_in,omitempty"`
	TypeCode    string   `json:"type_code,omitempty"`
	Seals       []string `json:"seals,omitempty"`
}

// Location summarizes origin/destination F9/D9/R4 entries.
type Location struct {
	Role  string `json:"role"` // origin, destination, ramp
	City  string `json:"city,omitempty"`
	State string `json:"state,omitempty"`
	SPLC  string `json:"splc,omitempty"`
}

// RouteHop represents an R2/W5 interchange routing leg.
type RouteHop struct {
	Role     string `json:"role"`
	Sequence string `json:"sequence,omitempty"`
	SCAC     string `json:"scac"`
	Junction string `json:"junction,omitempty"`
}

// Party represents an N1/N3/N4 party.
type Party struct {
	Qualifier string `json:"qualifier"`
	Name      string `json:"name,omitempty"`
	Address   string `json:"address,omitempty"`
	City      string `json:"city,omitempty"`
	State     string `json:"state,omitempty"`
	Postal    string `json:"postal,omitempty"`
}

// LadingItem summarizes an L5/L0/LH1 commodity entry.
type LadingItem struct {
	LineNo      string `json:"line_no,omitempty"`
	Description string `json:"description,omitempty"`
	STCC        string `json:"stcc,omitempty"`
	STCCValid   bool   `json:"stcc_valid"`
	WeightLbs   int64  `json:"weight_lbs,omitempty"`
	HazmatUN    string `json:"hazmat_un,omitempty"`
}

// Finding represents a structural or reconciliation finding.
type Finding struct {
	Severity string `json:"severity"` // error, warning, info
	Code     string `json:"code"`
	Segment  string `json:"segment,omitempty"`
	Position int    `json:"position,omitempty"`
	Message  string `json:"message"`
}

// TransactionSet holds one parsed ST..SE rail X12 transaction set.
type TransactionSet struct {
	SetID         string       `json:"set_id"`
	SetName       string       `json:"set_name"`
	ControlNumber string       `json:"control_number"`
	ImplRef       string       `json:"impl_ref,omitempty"`
	SegmentCount  int          `json:"segment_count"`
	ReportedCount int          `json:"reported_segment_count"`
	Equipment     []Equipment  `json:"equipment,omitempty"`
	Locations     []Location   `json:"locations,omitempty"`
	Routes        []RouteHop   `json:"routes,omitempty"`
	Parties       []Party      `json:"parties,omitempty"`
	Lading        []LadingItem `json:"lading,omitempty"`
	ChargeSumCts  int64        `json:"charge_sum_cents,omitempty"`
	L3TotalCts    int64        `json:"l3_total_cents,omitempty"`
	HasL3Total    bool         `json:"has_l3_total,omitempty"`
	StatusCodes   []string     `json:"status_codes,omitempty"`
	Segments      []Segment    `json:"-"`
}

// Document holds a parsed X12 interchange.
type Document struct {
	OK               bool             `json:"ok"`
	ElementSep       string           `json:"element_sep"`
	SegmentTerm      string           `json:"segment_term"`
	SubElemSep       string           `json:"sub_elem_sep"`
	SenderQual       string           `json:"sender_qual"`
	SenderID         string           `json:"sender_id"`
	ReceiverQual     string           `json:"receiver_qual"`
	ReceiverID       string           `json:"receiver_id"`
	ISAControlNumber string           `json:"isa_control_number"`
	ISAVersion       string           `json:"isa_version"`
	FunctionalID     string           `json:"functional_id"`
	GSControlNumber  string           `json:"gs_control_number"`
	GSVersion        string           `json:"gs_version"`
	GSSenderCode     string           `json:"gs_sender_code"`
	GSReceiverCode   string           `json:"gs_receiver_code"`
	TransactionSets  []TransactionSet `json:"transaction_sets"`
	Findings         []Finding        `json:"findings,omitempty"`
	ErrorCount       int              `json:"error_count"`
	WarningCount     int              `json:"warning_count"`
}

func elem(seg Segment, idx int) string {
	if idx < 0 || idx >= len(seg.Elements) {
		return ""
	}
	return strings.TrimSpace(seg.Elements[idx])
}

func parseCents(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	if idx := strings.IndexByte(s, '.'); idx >= 0 {
		whole, err1 := strconv.ParseInt(s[:idx], 10, 64)
		fracStr := s[idx+1:]
		if len(fracStr) == 1 {
			fracStr += "0"
		} else if len(fracStr) > 2 {
			fracStr = fracStr[:2]
		} else if len(fracStr) == 0 {
			fracStr = "00"
		}
		frac, err2 := strconv.ParseInt(fracStr, 10, 64)
		if err1 != nil || err2 != nil {
			return 0, false
		}
		v := whole*100 + frac
		if neg {
			v = -v
		}
		return v, true
	}
	// X12 N2 implied-decimal cents (no dot)
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	if neg {
		v = -v
	}
	return v, true
}

func parseInt64(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	if idx := strings.IndexByte(s, '.'); idx >= 0 {
		s = s[:idx]
	}
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

func isValidSTCC(s string) bool {
	if len(s) != 7 {
		return false
	}
	for i := 0; i < 7; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (d *Document) addFinding(sev, code, segID string, pos int, msg string) {
	d.Findings = append(d.Findings, Finding{Severity: sev, Code: code, Segment: segID, Position: pos, Message: msg})
	if sev == "error" {
		d.ErrorCount++
	} else if sev == "warning" {
		d.WarningCount++
	}
}

// Parse parses a North American Rail ANSI X12 interchange and runs structural audits.
func Parse(raw []byte) (Document, error) {
	if len(raw) > MaxPayloadBytes {
		return Document{}, ErrOversized
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return Document{}, ErrEmpty
	}
	text := string(trimmed)
	if len(text) < 106 || !strings.HasPrefix(text, "ISA") {
		return Document{}, ErrNoISA
	}
	elemSep := text[3]
	subSep := text[104]
	segTerm := text[105]
	// Handle CR/LF wrapped segment terminators gracefully
	rawSegs := strings.Split(text, string(segTerm))
	var segs []Segment
	for _, rs := range rawSegs {
		s := strings.Trim(rs, "\r\n ")
		if s == "" {
			continue
		}
		parts := strings.Split(s, string(elemSep))
		segs = append(segs, Segment{ID: strings.TrimSpace(parts[0]), Elements: parts[1:], Position: len(segs) + 1})
	}
	doc := Document{
		ElementSep:  string(elemSep),
		SegmentTerm: string(segTerm),
		SubElemSep:  string(subSep),
	}

	var curTS *TransactionSet
	tsStartPos := 0
	var curParty *Party
	var curEquip *Equipment
	hasIEA, hasGE := false, false

	for _, seg := range segs {
		switch seg.ID {
		case "ISA":
			doc.SenderQual = elem(seg, 4)
			doc.SenderID = elem(seg, 5)
			doc.ReceiverQual = elem(seg, 6)
			doc.ReceiverID = elem(seg, 7)
			doc.ISAVersion = elem(seg, 11)
			doc.ISAControlNumber = elem(seg, 12)
		case "GS":
			doc.FunctionalID = elem(seg, 0)
			doc.GSSenderCode = elem(seg, 1)
			doc.GSReceiverCode = elem(seg, 2)
			doc.GSControlNumber = elem(seg, 5)
			doc.GSVersion = elem(seg, 7)
		case "GE":
			hasGE = true
			if c := elem(seg, 1); c != "" && doc.GSControlNumber != "" && c != doc.GSControlNumber {
				doc.addFinding("error", "GS_GE_CONTROL_MISMATCH", "GE", seg.Position, fmt.Sprintf("GE02 %q != GS06 %q", c, doc.GSControlNumber))
			}
		case "IEA":
			hasIEA = true
			if c := elem(seg, 1); c != "" && doc.ISAControlNumber != "" && c != doc.ISAControlNumber {
				doc.addFinding("error", "ISA_IEA_CONTROL_MISMATCH", "IEA", seg.Position, fmt.Sprintf("IEA02 %q != ISA13 %q", c, doc.ISAControlNumber))
			}
		case "ST":
			setID := elem(seg, 0)
			name := supportedSets[setID]
			if name == "" {
				name = "X12 Transaction Set " + setID
				doc.addFinding("warning", "UNSUPPORTED_RAIL_SET", "ST", seg.Position, fmt.Sprintf("transaction set %q is outside core rail sets (404/417/410/418/322)", setID))
			}
			tsStartPos = seg.Position
			curParty = nil
			curEquip = nil
			curTS = &TransactionSet{
				SetID:         setID,
				SetName:       name,
				ControlNumber: elem(seg, 1),
				ImplRef:       elem(seg, 2),
				Segments:      []Segment{seg},
			}
		case "SE":
			if curTS == nil {
				doc.addFinding("error", "ORPHAN_SE", "SE", seg.Position, "SE encountered without matching ST")
				continue
			}
			curTS.Segments = append(curTS.Segments, seg)
			actual := seg.Position - tsStartPos + 1
			reported := int(parseInt64(elem(seg, 0)))
			curTS.SegmentCount = actual
			curTS.ReportedCount = reported
			if reported != actual {
				doc.addFinding("error", "SE01_COUNT_MISMATCH", "SE", seg.Position, fmt.Sprintf("SE01 reported %d segments, actual %d", reported, actual))
			}
			if ctrl := elem(seg, 1); ctrl != curTS.ControlNumber {
				doc.addFinding("error", "ST_SE_CONTROL_MISMATCH", "SE", seg.Position, fmt.Sprintf("SE02 %q != ST02 %q", ctrl, curTS.ControlNumber))
			}
			if curTS.HasL3Total && curTS.ChargeSumCts != curTS.L3TotalCts {
				doc.addFinding("error", "INVOICE_TOTAL_MISMATCH", "L3", seg.Position, fmt.Sprintf("sum(L104) %d cents != L305 %d cents", curTS.ChargeSumCts, curTS.L3TotalCts))
			}
			doc.TransactionSets = append(doc.TransactionSets, *curTS)
			curTS = nil
			curParty = nil
			curEquip = nil
		default:
			if curTS == nil {
				continue
			}
			curTS.Segments = append(curTS.Segments, seg)
			switch seg.ID {
			case "N7":
				init := strings.ToUpper(elem(seg, 0))
				num := elem(seg, 1)
				eq := Equipment{
					Initial:     init,
					Number:      num,
					EquipmentID: init + num,
					NetLbs:      parseInt64(elem(seg, 2)),
					TareLbs:     parseInt64(elem(seg, 7)),
					TypeCode:    elem(seg, 10),
					LengthIn:    parseInt64(elem(seg, 14)),
				}
				if g := parseInt64(elem(seg, 6)); g > 0 {
					eq.GrossLbs = g
				}
				if eq.GrossLbs > 0 && eq.TareLbs > 0 && eq.NetLbs > 0 && eq.GrossLbs-eq.TareLbs != eq.NetLbs {
					doc.addFinding("warning", "N7_WEIGHT_MISMATCH", "N7", seg.Position, fmt.Sprintf("%s: gross(%d) - tare(%d) != net(%d)", eq.EquipmentID, eq.GrossLbs, eq.TareLbs, eq.NetLbs))
				}
				curTS.Equipment = append(curTS.Equipment, eq)
				curEquip = &curTS.Equipment[len(curTS.Equipment)-1]
			case "W2":
				init := strings.ToUpper(elem(seg, 0))
				num := elem(seg, 1)
				eq := Equipment{Initial: init, Number: num, EquipmentID: init + num, TypeCode: elem(seg, 2)}
				curTS.Equipment = append(curTS.Equipment, eq)
				curEquip = &curTS.Equipment[len(curTS.Equipment)-1]
			case "M7":
				if curEquip != nil {
					for _, s := range seg.Elements {
						if sv := strings.TrimSpace(s); sv != "" {
							curEquip.Seals = append(curEquip.Seals, sv)
						}
					}
				}
			case "F9":
				curTS.Locations = append(curTS.Locations, Location{Role: "origin", City: elem(seg, 1), State: elem(seg, 2), SPLC: elem(seg, 5)})
			case "D9":
				curTS.Locations = append(curTS.Locations, Location{Role: "destination", City: elem(seg, 1), State: elem(seg, 2), SPLC: elem(seg, 5)})
			case "R4":
				curTS.Locations = append(curTS.Locations, Location{Role: elem(seg, 0), City: elem(seg, 3), State: elem(seg, 4), SPLC: elem(seg, 2)})
			case "R2":
				curTS.Routes = append(curTS.Routes, RouteHop{Role: elem(seg, 1), SCAC: elem(seg, 0), Junction: elem(seg, 2)})
			case "W5":
				curTS.Routes = append(curTS.Routes, RouteHop{Role: "interchange", SCAC: elem(seg, 0), Junction: elem(seg, 1)})
			case "N1":
				curTS.Parties = append(curTS.Parties, Party{Qualifier: elem(seg, 0), Name: elem(seg, 1)})
				curParty = &curTS.Parties[len(curTS.Parties)-1]
			case "N3":
				if curParty != nil {
					curParty.Address = elem(seg, 0)
				}
			case "N4":
				if curParty != nil {
					curParty.City = elem(seg, 0)
					curParty.State = elem(seg, 1)
					curParty.Postal = elem(seg, 2)
				}
			case "L5":
				stcc := elem(seg, 2)
				item := LadingItem{LineNo: elem(seg, 0), Description: elem(seg, 1), STCC: stcc}
				if stcc != "" {
					item.STCCValid = isValidSTCC(stcc)
					if !item.STCCValid {
						doc.addFinding("warning", "INVALID_STCC_STRUCTURE", "L5", seg.Position, fmt.Sprintf("STCC %q must be 7 ASCII digits", stcc))
					}
				}
				curTS.Lading = append(curTS.Lading, item)
			case "L0":
				if len(curTS.Lading) > 0 {
					curTS.Lading[len(curTS.Lading)-1].WeightLbs = parseInt64(elem(seg, 3))
				}
			case "LH1":
				un := elem(seg, 2)
				if len(curTS.Lading) > 0 {
					curTS.Lading[len(curTS.Lading)-1].HazmatUN = un
				} else {
					curTS.Lading = append(curTS.Lading, LadingItem{HazmatUN: un})
				}
			case "L1":
				if c, ok := parseCents(elem(seg, 3)); ok {
					curTS.ChargeSumCts += c
				}
			case "L3":
				if c, ok := parseCents(elem(seg, 4)); ok {
					curTS.L3TotalCts = c
					curTS.HasL3Total = true
				}
			case "Q5":
				if code := elem(seg, 0); code != "" {
					curTS.StatusCodes = append(curTS.StatusCodes, code)
				}
			}
		}
	}
	if curTS != nil {
		doc.addFinding("error", "UNCLOSED_ST", "ST", tsStartPos, "ST segment missing closing SE")
	}
	if !hasGE {
		doc.addFinding("error", "MISSING_GE", "GE", len(segs), "missing closing GE trailer")
	}
	if !hasIEA {
		doc.addFinding("error", "MISSING_IEA", "IEA", len(segs), "missing closing IEA trailer")
	}
	doc.OK = doc.ErrorCount == 0
	return doc, nil
}
