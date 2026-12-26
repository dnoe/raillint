package teltsi

// ProfileAudit summarizes readiness against an EU regulatory profile using integer percentages.
type ProfileAudit struct {
	Profile  string    `json:"profile"`
	Label    string    `json:"label"`
	Ready    bool      `json:"ready"`
	ScorePct int64     `json:"score_pct"`
	Findings []Finding `json:"findings,omitempty"`
}

// AuditProfiles evaluates a parsed TEL TSI Document against:
//   - eu_tel_tsi_2026: Commission Implementing Regulation (EU) 2026/253 (live March 2, 2026)
//   - eu_efti_2027:    Regulation (EU) 2020/1056 eFTI freight information readiness (July 9, 2027)
func AuditProfiles(doc Document) []ProfileAudit {
	return []ProfileAudit{auditTELTSI2026(doc), auditEFTI2027(doc)}
}

func auditTELTSI2026(doc Document) ProfileAudit {
	checks := 6
	passed := 0
	var findings []Finding
	check := func(ok bool, code, field, msg string) {
		if ok {
			passed++
		} else {
			findings = append(findings, Finding{Severity: "warning", Code: code, Field: field, Message: msg})
		}
	}
	check(doc.MessageRefID != "", "TELTSI_MISSING_REF", "MessageIdentifier", "missing MessageIdentifier/MessageReference")
	check(doc.MessageDateTime != "", "TELTSI_MISSING_TS", "MessageDateTime", "missing MessageDateTime")
	check(is4DigitCompany(doc.SenderID) && is4DigitCompany(doc.RecipientID), "TELTSI_ERA_CODES", "Sender/Recipient", "Sender and Recipient must use 4-digit ERA company codes")
	check(doc.TrainOperationalID != "" || doc.ConsignmentOrderRef != "", "TELTSI_MISSING_TRAIN_ID", "TrainOperationalIdentification", "missing TrainOperationalIdentification or ConsignmentOrderNumber")
	allEVN := len(doc.Wagons) > 0
	for _, w := range doc.Wagons {
		if !w.EVNValid {
			allEVN = false
			break
		}
	}
	check(allEVN, "TELTSI_EVN_CHECK", "WagonNumberFreight", "all wagons must carry valid 12-digit UIC EVNs")
	check(doc.ErrorCount == 0, "TELTSI_STRUCTURAL_OK", "document", "document must have zero structural/reconciliation errors")
	score := int64((passed * 100) / checks)
	return ProfileAudit{
		Profile:  "eu_tel_tsi_2026",
		Label:    "EU Telematics TSI — Reg (EU) 2026/253 v4.0",
		Ready:    passed == checks,
		ScorePct: score,
		Findings: findings,
	}
}

func auditEFTI2027(doc Document) ProfileAudit {
	checks := 5
	passed := 0
	var findings []Finding
	check := func(ok bool, code, field, msg string) {
		if ok {
			passed++
		} else {
			findings = append(findings, Finding{Severity: "info", Code: code, Field: field, Message: msg})
		}
	}
	check(doc.MessageRefID != "", "EFTI_MISSING_REF", "MessageIdentifier", "eFTI dataset requires a unique message identifier")
	check(doc.ConsignmentOrderRef != "" || doc.UIL != "", "EFTI_MISSING_UIL", "UIL", "include eFTI Unique Identification Link (UIL) or ECN consignment reference")
	check(doc.EFTIPlatformID != "", "EFTI_MISSING_PLATFORM", "EFTIPlatformID", "include certified eFTI platform ID for July 9, 2027 authority inspections")
	check(doc.OriginLocation != "" && doc.DestinationLocation != "", "EFTI_MISSING_OD", "Origin/Destination", "origin and destination locations required for eFTI consignment dataset")
	check(len(doc.Wagons) > 0 && doc.ErrorCount == 0, "EFTI_WAGON_READY", "WagonData", "valid wagon EVN list with zero errors required for eFTI readiness")
	score := int64((passed * 100) / checks)
	return ProfileAudit{
		Profile:  "eu_efti_2027",
		Label:    "EU eFTI Readiness — Reg (EU) 2020/1056 (July 9, 2027)",
		Ready:    passed == checks,
		ScorePct: score,
		Findings: findings,
	}
}
