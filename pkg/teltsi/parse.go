package teltsi

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/raillint/pkg/evn"
)

// Finding describes a validation or compliance issue.
type Finding struct {
	Severity string `json:"severity"` // error, warning, info
	Code     string `json:"code"`
	Field    string `json:"field,omitempty"`
	Message  string `json:"message"`
}

// Wagon summarizes a freight wagon element in a TEL TSI message.
type Wagon struct {
	EVN            string `json:"evn"`
	EVNValid       bool   `json:"evn_valid"`
	CountryCode    string `json:"country_code,omitempty"`
	WagonClass     string `json:"wagon_class,omitempty"`
	Position       int    `json:"position"`
	WeightKG       int64  `json:"weight_kg,omitempty"`
	LengthDM       int64  `json:"length_dm,omitempty"`
	RIDUNNumber    string `json:"rid_un_number,omitempty"`
	ConsignmentRef string `json:"consignment_ref,omitempty"`
}

// Document represents a parsed EU Telematics TSI / TAF TSI XML message.
type Document struct {
	OK                    bool      `json:"ok"`
	MessageType           string    `json:"message_type"`
	MessageRefID          string    `json:"message_ref_id,omitempty"`
	MessageDateTime       string    `json:"message_date_time,omitempty"`
	SenderID              string    `json:"sender_id,omitempty"`
	RecipientID           string    `json:"recipient_id,omitempty"`
	SchemaVersion         string    `json:"schema_version,omitempty"`
	TrainOperationalID    string    `json:"train_operational_id,omitempty"`
	OriginLocation        string    `json:"origin_location,omitempty"`
	DestinationLocation   string    `json:"destination_location,omitempty"`
	PlannedDepartureUTC   string    `json:"planned_departure_utc,omitempty"`
	PlannedArrivalUTC     string    `json:"planned_arrival_utc,omitempty"`
	ReportedTotalWeightKG int64     `json:"reported_total_weight_kg,omitempty"`
	ComputedTotalWeightKG int64     `json:"computed_total_weight_kg,omitempty"`
	ReportedTotalLengthDM int64     `json:"reported_total_length_dm,omitempty"`
	ComputedTotalLengthDM int64     `json:"computed_total_length_dm,omitempty"`
	ConsignorName         string    `json:"consignor_name,omitempty"`
	ConsigneeName         string    `json:"consignee_name,omitempty"`
	ConsignmentOrderRef   string    `json:"consignment_order_ref,omitempty"`
	EFTIPlatformID        string    `json:"efti_platform_id,omitempty"`
	UIL                   string    `json:"uil,omitempty"`
	Wagons                []Wagon   `json:"wagons,omitempty"`
	Findings              []Finding `json:"findings,omitempty"`
	ErrorCount            int       `json:"error_count"`
	WarningCount          int       `json:"warning_count"`
}

func (d *Document) addFinding(sev, code, field, msg string) {
	d.Findings = append(d.Findings, Finding{Severity: sev, Code: code, Field: field, Message: msg})
	if sev == "error" {
		d.ErrorCount++
	} else if sev == "warning" {
		d.WarningCount++
	}
}

func is4DigitCompany(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseInt64Flexible(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if idx := strings.IndexByte(s, '.'); idx >= 0 {
		frac := s[idx+1:]
		if strings.IndexByte(frac, '.') >= 0 {
			return 0, fmt.Errorf("multiple decimal points in %q", s)
		}
		for i := 0; i < len(frac); i++ {
			if frac[i] < '0' || frac[i] > '9' {
				return 0, fmt.Errorf("non-digit fractional character in %q", s)
			}
		}
		intPart := s[:idx]
		if intPart == "" || intPart == "-" || intPart == "+" {
			if frac == "" {
				return 0, fmt.Errorf("invalid numeric value %q", s)
			}
			intPart += "0"
		}
		return strconv.ParseInt(intPart, 10, 64)
	}
	return strconv.ParseInt(s, 10, 64)
}

func parseMeasure(doc *Document, field, val string, mult int64) int64 {
	v, err := parseInt64Flexible(val)
	if err != nil {
		doc.addFinding("error", "INVALID_NUMERIC_VALUE", field, fmt.Sprintf("invalid numeric value %q", val))
		return 0
	}
	if v < 0 {
		doc.addFinding("error", "NEGATIVE_MEASURE", field, fmt.Sprintf("negative value %q not allowed", val))
		return 0
	}
	return v * mult
}

// Parse runs byte-0 XXE and PHI firewalls, parses supported EU TEL TSI / TAF TSI XML messages,
// and validates EVNs, ERA company codes, weights, lengths, and chronology.
func Parse(raw []byte) (Document, error) {
	if err := EnforceNonPHI(raw); err != nil {
		return Document{}, err
	}
	root, err := InspectProlog(raw)
	if err != nil {
		return Document{}, err
	}

	known := map[string]bool{
		"TrainCompositionMessage":     true,
		"PathDetailsMessage":          true,
		"WagonDepartureNotice":        true,
		"WagonArrivalNotice":          true,
		"TrainRunningForecastMessage": true,
		"ConsignmentOrderMessage":     true,
	}
	if !known[root] {
		return Document{}, fmt.Errorf("%w: %q", ErrUnknownMessage, root)
	}

	doc := Document{MessageType: root}
	dec := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})))
	var stack []string
	var curWagon *Wagon
	var textBuf strings.Builder

	inAncestor := func(name string) bool {
		for _, s := range stack {
			if s == name {
				return true
			}
		}
		return false
	}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Document{}, fmt.Errorf("XML decode error: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			stack = append(stack, name)
			textBuf.Reset()
			for _, a := range t.Attr {
				if strings.EqualFold(a.Name.Local, "schemaVersion") || strings.EqualFold(a.Name.Local, "version") {
					doc.SchemaVersion = a.Value
				}
			}
			if name == "WagonData" || name == "Wagon" {
				doc.Wagons = append(doc.Wagons, Wagon{Position: len(doc.Wagons) + 1})
				curWagon = &doc.Wagons[len(doc.Wagons)-1]
			}
		case xml.CharData:
			textBuf.Write(t)
		case xml.EndElement:
			name := t.Name.Local
			val := strings.TrimSpace(textBuf.String())
			if val != "" {
				switch name {
				case "MessageIdentifier", "MessageReference":
					if doc.MessageRefID == "" {
						doc.MessageRefID = val
					}
				case "MessageDateTime":
					if doc.MessageDateTime == "" {
						doc.MessageDateTime = val
					}
				case "Sender", "SenderReference":
					if doc.SenderID == "" {
						doc.SenderID = val
					}
				case "Recipient", "RecipientReference":
					if doc.RecipientID == "" {
						doc.RecipientID = val
					}
				case "TrainOperationalIdentification", "TrainID":
					if doc.TrainOperationalID == "" {
						doc.TrainOperationalID = val
					}
				case "Core":
					if inAncestor("TrainOperationalIdentification") && doc.TrainOperationalID == "" {
						doc.TrainOperationalID = val
					}
				case "OriginLocation", "TransfereeIM", "DepartureLocation":
					if doc.OriginLocation == "" {
						doc.OriginLocation = val
					}
				case "DestinationLocation", "ArrivalLocation":
					if doc.DestinationLocation == "" {
						doc.DestinationLocation = val
					}
				case "PlannedDepartureDateTime", "DepartureDateTime":
					if doc.PlannedDepartureUTC == "" {
						doc.PlannedDepartureUTC = val
					}
				case "PlannedArrivalDateTime", "ArrivalDateTime":
					if doc.PlannedArrivalUTC == "" {
						doc.PlannedArrivalUTC = val
					}
				case "TrainWeight", "TotalWeightKG":
					doc.ReportedTotalWeightKG = parseMeasure(&doc, name, val, 1)
				case "TrainLength", "TotalLengthDM":
					doc.ReportedTotalLengthDM = parseMeasure(&doc, name, val, 1)
				case "TrainLengthM":
					doc.ReportedTotalLengthDM = parseMeasure(&doc, name, val, 10)
				case "Consignor", "ConsignorName":
					if doc.ConsignorName == "" {
						doc.ConsignorName = val
					}
				case "Consignee", "ConsigneeName":
					if doc.ConsigneeName == "" {
						doc.ConsigneeName = val
					}
				case "ConsignmentOrderNumber", "ECNNumber":
					if doc.ConsignmentOrderRef == "" {
						doc.ConsignmentOrderRef = val
					}
				case "EFTIPlatformID":
					doc.EFTIPlatformID = val
				case "UniqueIdentificationLink", "UIL":
					doc.UIL = val
				case "WagonNumberFreight", "EVN":
					if curWagon == nil {
						doc.Wagons = append(doc.Wagons, Wagon{Position: len(doc.Wagons) + 1})
						curWagon = &doc.Wagons[len(doc.Wagons)-1]
					}
					parsedEVN, evnErr := evn.Parse(val)
					curWagon.EVN = parsedEVN.Normalized
					curWagon.EVNValid = evnErr == nil
					curWagon.CountryCode = parsedEVN.CountryCode
					curWagon.WagonClass = parsedEVN.WagonClassDesc
					if evnErr != nil {
						doc.addFinding("error", "INVALID_EVN", "WagonNumberFreight", fmt.Sprintf("wagon %d: %s (%v)", curWagon.Position, val, evnErr))
					}
				case "WagonWeight", "TotalWeight", "GrossWeightKG":
					if curWagon != nil {
						curWagon.WeightKG = parseMeasure(&doc, name, val, 1)
					}
				case "WagonLengthDM", "LengthDM":
					if curWagon != nil {
						curWagon.LengthDM = parseMeasure(&doc, name, val, 1)
					}
				case "WagonLengthM":
					if curWagon != nil {
						curWagon.LengthDM = parseMeasure(&doc, name, val, 10)
					}
				case "UNNumber", "RIDUNNumber":
					if curWagon != nil {
						curWagon.RIDUNNumber = val
					}
				}
			}
			if name == "WagonData" || name == "Wagon" {
				curWagon = nil
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			textBuf.Reset()
		}
	}

	// Reconcile totals
	for _, w := range doc.Wagons {
		doc.ComputedTotalWeightKG += w.WeightKG
		doc.ComputedTotalLengthDM += w.LengthDM
	}
	if doc.ReportedTotalWeightKG > 0 && doc.ComputedTotalWeightKG > 0 && doc.ReportedTotalWeightKG != doc.ComputedTotalWeightKG {
		doc.addFinding("error", "TRAIN_WEIGHT_MISMATCH", "TrainWeight", fmt.Sprintf("reported %d kg != sum(wagons) %d kg", doc.ReportedTotalWeightKG, doc.ComputedTotalWeightKG))
	}
	if doc.ReportedTotalLengthDM > 0 && doc.ComputedTotalLengthDM > 0 && doc.ReportedTotalLengthDM != doc.ComputedTotalLengthDM {
		doc.addFinding("error", "TRAIN_LENGTH_MISMATCH", "TrainLength", fmt.Sprintf("reported %d dm != sum(wagons) %d dm", doc.ReportedTotalLengthDM, doc.ComputedTotalLengthDM))
	}
	if doc.SenderID != "" && !is4DigitCompany(doc.SenderID) {
		doc.addFinding("warning", "NON_ERA_SENDER_CODE", "Sender", fmt.Sprintf("sender %q is not a 4-digit ERA company code", doc.SenderID))
	}
	if doc.RecipientID != "" && !is4DigitCompany(doc.RecipientID) {
		doc.addFinding("warning", "NON_ERA_RECIPIENT_CODE", "Recipient", fmt.Sprintf("recipient %q is not a 4-digit ERA company code", doc.RecipientID))
	}
	if doc.PlannedDepartureUTC != "" && doc.PlannedArrivalUTC != "" {
		dep, e1 := time.Parse(time.RFC3339, doc.PlannedDepartureUTC)
		arr, e2 := time.Parse(time.RFC3339, doc.PlannedArrivalUTC)
		if e1 == nil && e2 == nil && arr.Before(dep) {
			doc.addFinding("error", "CHRONOLOGY_VIOLATION", "PlannedArrivalDateTime", "planned arrival precedes planned departure")
		}
	}
	doc.OK = doc.ErrorCount == 0
	return doc, nil
}
