package railx12

import (
	"fmt"
	"strings"
	"time"
)

// SynthesizeAck generates a valid X12 997 or 999 Functional/Implementation Acknowledgment
// swapping ISA/GS sender and receiver identifiers from the source Document.
func SynthesizeAck(doc Document, ackType string, now time.Time) (string, error) {
	t := strings.TrimSpace(ackType)
	if t == "" {
		t = "997"
	}
	if t != "997" && t != "999" {
		return "", fmt.Errorf("unsupported acknowledgment type %q (expected 997 or 999)", ackType)
	}
	es := doc.ElementSep
	if es == "" {
		es = "*"
	}
	st := doc.SegmentTerm
	if st == "" {
		st = "~"
	}
	sub := doc.SubElemSep
	if sub == "" {
		sub = ":"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	isaDate := now.Format("060102")
	gsDate := now.Format("20060102")
	hhmm := now.Format("1504")
	isaCtrl := fmt.Sprintf("%09s", padTrunc(doc.ISAControlNumber, 9))
	if strings.TrimSpace(doc.ISAControlNumber) == "" {
		isaCtrl = "000000001"
	}
	gsCtrl := doc.GSControlNumber
	if gsCtrl == "" {
		gsCtrl = "1"
	}

	var b strings.Builder
	writeSeg := func(parts ...string) {
		b.WriteString(strings.Join(parts, es))
		b.WriteString(st)
		b.WriteByte('\n')
	}

	writeSeg("ISA", "00", "          ", "00", "          ",
		padRight(doc.ReceiverQual, 2), padRight(doc.ReceiverID, 15),
		padRight(doc.SenderQual, 2), padRight(doc.SenderID, 15),
		isaDate, hhmm, "U", "00401", isaCtrl, "0", "P", sub)
	ver := "004010"
	if t == "999" {
		ver = "005010X231A1"
	}
	writeSeg("GS", "FA", nonEmpty(doc.GSReceiverCode, doc.ReceiverID), nonEmpty(doc.GSSenderCode, doc.SenderID), gsDate, hhmm, gsCtrl, "X", ver)

	stSegCount := 0
	if t == "999" {
		writeSeg("ST", "999", "0001", ver)
	} else {
		writeSeg("ST", "997", "0001")
	}
	stSegCount++

	funcID := nonEmpty(doc.FunctionalID, "SR")
	writeSeg("AK1", funcID, gsCtrl)
	stSegCount++

	accepted := 0
	for _, ts := range doc.TransactionSets {
		writeSeg("AK2", ts.SetID, ts.ControlNumber)
		stSegCount++
		setHasErr := false
		for _, f := range doc.Findings {
			if f.Severity == "error" {
				setHasErr = true
				if t == "999" {
					writeSeg("IK3", nonEmpty(f.Segment, "ST"), fmt.Sprintf("%d", maxInt(1, f.Position)), "", "8")
					stSegCount++
					writeSeg("IK4", "1", "", "I12", truncStr(f.Message, 48))
					stSegCount++
				} else {
					writeSeg("AK3", nonEmpty(f.Segment, "ST"), fmt.Sprintf("%d", maxInt(1, f.Position)), "", "8")
					stSegCount++
					writeSeg("AK4", "1", "", "7", truncStr(f.Message, 48))
					stSegCount++
				}
			}
		}
		if setHasErr {
			if t == "999" {
				writeSeg("IK5", "R", "5")
			} else {
				writeSeg("AK5", "R", "5")
			}
		} else {
			accepted++
			if t == "999" {
				writeSeg("IK5", "A")
			} else {
				writeSeg("AK5", "A")
			}
		}
		stSegCount++
	}

	grpStatus := "A"
	if accepted == 0 && len(doc.TransactionSets) > 0 {
		grpStatus = "R"
	} else if accepted < len(doc.TransactionSets) {
		grpStatus = "P"
	}
	writeSeg("AK9", grpStatus, fmt.Sprintf("%d", len(doc.TransactionSets)), fmt.Sprintf("%d", len(doc.TransactionSets)), fmt.Sprintf("%d", accepted))
	stSegCount++
	stSegCount++ // SE itself
	writeSeg("SE", fmt.Sprintf("%d", stSegCount), "0001")
	writeSeg("GE", "1", gsCtrl)
	writeSeg("IEA", "1", isaCtrl)
	return strings.TrimRight(b.String(), "\n"), nil
}

func padRight(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s + strings.Repeat(" ", n-len(s))
}

func padTrunc(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

func truncStr(s string, n int) string {
	s = strings.NewReplacer("*", " ", "~", " ", "\r", " ", "\n", " ").Replace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
