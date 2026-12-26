package aei

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var ErrEmptyConsist = errors.New("AEI consist payload is empty")

// ConsistUnit represents a locomotive, railcar, or EOT in a wayside AEI consist report.
type ConsistUnit struct {
	Sequence    int    `json:"sequence"`
	Type        string `json:"type"` // LOC, CAR, EQP, EOT
	EquipmentID string `json:"equipment_id"`
	Mark        string `json:"mark"`
	Number      string `json:"number"`
	Axles       int64  `json:"axles"`
	Side        string `json:"side,omitempty"`
	LengthDM    int64  `json:"length_dm,omitempty"`
	TagStatus   string `json:"tag_status,omitempty"` // READ, MISSING, BAD_TAG
	RawHex      string `json:"raw_hex,omitempty"`
}

// ConsistReport holds a parsed AAR S-918A wayside consist report with axle reconciliation.
type ConsistReport struct {
	OK              bool          `json:"ok"`
	SiteID          string        `json:"site_id,omitempty"`
	Timestamp       string        `json:"timestamp,omitempty"`
	Direction       string        `json:"direction,omitempty"`
	Track           string        `json:"track,omitempty"`
	SpeedDMPH       int64         `json:"speed_dmph,omitempty"` // tenths of mph (int64)
	ReportedAxles   int64         `json:"reported_axles"`
	ComputedAxles   int64         `json:"computed_axles"`
	ReportedCars    int64         `json:"reported_cars"`
	ComputedCars    int64         `json:"computed_cars"`
	LocomotiveCount int           `json:"locomotive_count"`
	CarCount        int           `json:"car_count"`
	Units           []ConsistUnit `json:"units"`
	Findings        []string      `json:"findings,omitempty"`
}

// ParseConsist parses an AAR S-918A wayside consist report (AEM/AEI, LOC, CAR/EQP, EOT, SUM lines).
func ParseConsist(raw []byte) (ConsistReport, error) {
	text := strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	if text == "" {
		return ConsistReport{}, ErrEmptyConsist
	}
	rep := ConsistReport{OK: true}
	seenEquip := make(map[string]bool)
	seq := 0
	hasSum := false

	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		fields := splitConsistFields(ln)
		if len(fields) == 0 {
			continue
		}
		tag := strings.ToUpper(fields[0])
		switch tag {
		case "AEM", "AEI":
			if len(fields) > 1 {
				rep.SiteID = fields[1]
			}
			if len(fields) > 2 {
				rep.Timestamp = fields[2]
			}
			if len(fields) > 3 {
				rep.Direction = fields[3]
			}
			if len(fields) > 4 {
				rep.SpeedDMPH = parseTenthsInt(fields[4])
			}
			if len(fields) > 5 {
				rep.Track = fields[5]
			}
		case "LOC", "CAR", "EQP", "EOT":
			seq++
			u := ConsistUnit{Sequence: seq, Type: tag, TagStatus: "READ"}
			idx := 1
			if len(fields) > 1 {
				mark := strings.ToUpper(fields[1])
				num := ""
				idx = 2
				if len(fields) > 2 && isDigits(fields[2]) {
					num = fields[2]
					idx = 3
				} else {
					mark, num = splitEquipID(mark)
				}
				u.Mark = mark
				u.Number = num
				u.EquipmentID = mark + num
			}
			if len(fields) > idx && isDigits(fields[idx]) {
				v, _ := strconv.ParseInt(fields[idx], 10, 64)
				u.Axles = v
				idx++
			}
			for j := idx; j < len(fields); j++ {
				tok := strings.ToUpper(fields[j])
				switch {
				case tok == "L" || tok == "R" || tok == "LEFT" || tok == "RIGHT":
					u.Side = tok[:1]
				case tok == "MISSING" || tok == "NO_TAG" || tok == "BAD_TAG":
					u.TagStatus = tok
				case len(tok) == 32 && isHex(tok):
					u.RawHex = tok
				case strings.HasPrefix(tok, "LEN="):
					v, _ := strconv.ParseInt(strings.TrimPrefix(tok, "LEN="), 10, 64)
					u.LengthDM = v
				}
			}
			if u.TagStatus == "MISSING" || u.TagStatus == "NO_TAG" || u.EquipmentID == "" || strings.Contains(u.EquipmentID, "UNKNOWN") {
				rep.Findings = append(rep.Findings, fmt.Sprintf("MISSING_TAG_READ: unit %d (%s)", u.Sequence, u.Type))
				rep.OK = false
			} else if seenEquip[u.EquipmentID] {
				rep.Findings = append(rep.Findings, fmt.Sprintf("DUPLICATE_EQUIP_IN_CONSIST: %s", u.EquipmentID))
				rep.OK = false
			} else {
				seenEquip[u.EquipmentID] = true
			}
			rep.ComputedAxles += u.Axles
			if tag == "LOC" {
				rep.LocomotiveCount++
			} else if tag == "CAR" || tag == "EQP" {
				rep.CarCount++
				rep.ComputedCars++
			}
			rep.Units = append(rep.Units, u)
		case "SUM":
			hasSum = true
			for _, f := range fields[1:] {
				up := strings.ToUpper(f)
				if strings.HasPrefix(up, "AXLES=") {
					rep.ReportedAxles, _ = strconv.ParseInt(strings.TrimPrefix(up, "AXLES="), 10, 64)
				} else if strings.HasPrefix(up, "CARS=") {
					rep.ReportedCars, _ = strconv.ParseInt(strings.TrimPrefix(up, "CARS="), 10, 64)
				} else if isDigits(up) {
					if rep.ReportedAxles == 0 {
						rep.ReportedAxles, _ = strconv.ParseInt(up, 10, 64)
					} else if rep.ReportedCars == 0 {
						rep.ReportedCars, _ = strconv.ParseInt(up, 10, 64)
					}
				}
			}
		}
	}

	if hasSum && rep.ReportedAxles > 0 && rep.ReportedAxles != rep.ComputedAxles {
		rep.Findings = append(rep.Findings, fmt.Sprintf("AXLE_COUNT_MISMATCH: reported=%d computed=%d", rep.ReportedAxles, rep.ComputedAxles))
		rep.OK = false
	}
	if hasSum && rep.ReportedCars > 0 && rep.ReportedCars != rep.ComputedCars {
		rep.Findings = append(rep.Findings, fmt.Sprintf("CAR_COUNT_MISMATCH: reported=%d computed=%d", rep.ReportedCars, rep.ComputedCars))
		rep.OK = false
	}
	if len(rep.Units) == 0 {
		rep.OK = false
		rep.Findings = append(rep.Findings, "NO_UNITS_PARSED")
	}
	return rep, nil
}

func splitConsistFields(line string) []string {
	if strings.Contains(line, ",") {
		parts := strings.Split(line, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	if strings.Contains(line, "|") {
		parts := strings.Split(line, "|")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return strings.Fields(line)
}

func splitEquipID(s string) (string, string) {
	i := 0
	for i < len(s) && s[i] >= 'A' && s[i] <= 'Z' {
		i++
	}
	return s[:i], s[i:]
}

func parseTenthsInt(s string) int64 {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '.'); idx >= 0 {
		whole, err1 := strconv.ParseInt(s[:idx], 10, 64)
		fracStr := s[idx+1:]
		if len(fracStr) == 0 {
			fracStr = "0"
		}
		frac, err2 := strconv.ParseInt(fracStr[:1], 10, 64)
		if err1 == nil && err2 == nil {
			if whole < 0 {
				return whole*10 - frac
			}
			return whole*10 + frac
		}
	}
	v, _ := strconv.ParseInt(s, 10, 64)
	return v * 10
}

func isDigits(s string) bool {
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

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}
