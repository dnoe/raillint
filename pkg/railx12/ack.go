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
	clean := func(s string) string {
		return sanitizeAckField(s, es, st, sub)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	isaDate := now.Format("060102")
	gsDate := now.Format("20060102")
	hhmm := now.Format("1504")
	isaCtrlRaw := clean(doc.ISAControlNumber)
	isaCtrl := fmt.Sprintf("%09s", padTrunc(isaCtrlRaw, 9))
	if strings.TrimSpace(isaCtrlRaw) == "" {
		isaCtrl = "000000001"
	}
	gsCtrl := clean(doc.GSControlNumber)
	if strings.TrimSpace(gsCtrl) == "" {
		gsCtrl = "1"
	}

	isa11 := "U"
	isa12 := "00401"
	ver := "004010"
	if t == "999" {
		isa12 = "00501"
		ver = "005010X231A1"
		isa11 = "^"
		if isa11 == es || isa11 == st || isa11 == sub {
			isa11 = "U"
			if isa11 == es || isa11 == st || isa11 == sub {
				isa11 = "+"
			}
		}
	}

	var b strings.Builder
	writeSeg := func(parts ...string) {
		b.WriteString(strings.Join(parts, es))
		b.WriteString(st)
		b.WriteByte('\n')
	}

	writeSeg("ISA", "00", "          ", "00", "          ",
		padRight(clean(doc.ReceiverQual), 2), padRight(clean(doc.ReceiverID), 15),
		padRight(clean(doc.SenderQual), 2), padRight(clean(doc.SenderID), 15),
		isaDate, hhmm, isa11, isa12, isaCtrl, "0", "P", sub)
	writeSeg("GS", "FA",
		clean(nonEmpty(doc.GSReceiverCode, doc.ReceiverID)),
		clean(nonEmpty(doc.GSSenderCode, doc.SenderID)),
		gsDate, hhmm, gsCtrl, "X", ver)

	stSegCount := 0
	if t == "999" {
		writeSeg("ST", "999", "0001", ver)
	} else {
		writeSeg("ST", "997", "0001")
	}
	stSegCount++

	funcID := clean(nonEmpty(doc.FunctionalID, "SR"))
	writeSeg("AK1", funcID, gsCtrl)
	stSegCount++

	accepted := 0
	for _, ts := range doc.TransactionSets {
		writeSeg("AK2", clean(ts.SetID), clean(ts.ControlNumber))
		stSegCount++

		findings := ts.Findings
		if len(findings) == 0 && len(doc.TransactionSets) == 1 {
			// Backward-compatible fallback for caller-constructed single-set Documents with unscoped Findings.
			for _, f := range doc.Findings {
				if f.SetControl == "" {
					findings = append(findings, f)
				}
			}
		}

		setHasErr := false
		for _, f := range findings {
			if f.Severity != "error" {
				continue
			}
			setHasErr = true
			pos := f.RelativePos
			if pos <= 0 {
				pos = f.Position
			}
			msg := truncStr(clean(f.Message), 48)
			segName := clean(nonEmpty(f.Segment, "ST"))
			if t == "999" {
				writeSeg("IK3", segName, fmt.Sprintf("%d", maxInt(1, pos)), "", "8")
				stSegCount++
				writeSeg("IK4", "1", "", "I12", msg)
				stSegCount++
			} else {
				writeSeg("AK3", segName, fmt.Sprintf("%d", maxInt(1, pos)), "", "8")
				stSegCount++
				writeSeg("AK4", "1", "", "7", msg)
				stSegCount++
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

func sanitizeAckField(s, es, st, sub string) string {
	repl := []string{"\r", " ", "\n", " "}
	if es != "" {
		repl = append(repl, es, " ")
	}
	if st != "" {
		repl = append(repl, st, " ")
	}
	if sub != "" {
		repl = append(repl, sub, " ")
	}
	// Also strip default X12 delimiters if caller didn't match them.
	if es != "*" && st != "*" && sub != "*" {
		repl = append(repl, "*", " ")
	}
	if es != "~" && st != "~" && sub != "~" {
		repl = append(repl, "~", " ")
	}
	return strings.NewReplacer(repl...).Replace(s)
}

func truncStr(s string, n int) string {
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
