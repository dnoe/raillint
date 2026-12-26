package teltsi

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
)

// ErrPHIProhibited is returned by the byte-0 non-PHI / non-HIPAA firewall.
var ErrPHIProhibited = errors.New("ERR_PHI_PROHIBITED")

type phiRule struct {
	name string
	re   *regexp.Regexp
}

var phiRules = []phiRule{
	{"hl7_v2_pid_rxe", regexp.MustCompile(`(?m)^(MSH\|[^\r\n]*|PID\||RXE\||ORC\|)`)},
	{"fhir_patient_or_rx", regexp.MustCompile(`"resourceType"\s*:\s*"(Patient|MedicationRequest|MedicationDispense|DiagnosticReport|Observation|Encounter|Claim)"`)},
	{"fhir_xml_patient", regexp.MustCompile(`<(Patient|MedicationRequest|MedicationDispense|Prescription)(\s|>|/)`)},
	{"x12_hipaa_set", regexp.MustCompile(`ST\*(270|271|276|277|278|834|835|837)\*`)},
	{"explicit_phi_field", regexp.MustCompile(`(?i)(<|\")(patientName|patient_name|patientDOB|patient_dob|patientId|patient_id|medicalRecordNumber|mrn|socialSecurityNumber|ssn)(>|\s|:|\"|=)`)},
	{"ssn_pattern_tagged", regexp.MustCompile(`(?i)(ssn|social.?security)[^0-9]{0,12}\d{3}-\d{2}-\d{4}`)},
}

// EnforceNonPHI scans raw freight rail payloads and rejects prohibited healthcare/PHI content.
func EnforceNonPHI(raw []byte) error {
	sample := bytes.TrimSpace(raw)
	if len(sample) == 0 {
		return nil
	}
	for _, rule := range phiRules {
		if rule.re.Match(sample) {
			return fmt.Errorf("%w: prohibited healthcare/PHI marker detected (%s); railhook processes freight rail telemetry only", ErrPHIProhibited, rule.name)
		}
	}
	return nil
}
