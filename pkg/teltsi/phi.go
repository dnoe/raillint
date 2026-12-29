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
	{"fhir_xml_patient", regexp.MustCompile(`<(?:[A-Za-z0-9_-]+:)?(Patient|MedicationRequest|MedicationDispense|Prescription)(\s|>|/)`)},
	{"x12_hipaa_set", regexp.MustCompile(`ST[^A-Za-z0-9\r\n\t ](270|271|276|277|278|834|835|837)[^A-Za-z0-9\r\n\t ]`)},
	{"explicit_phi_field", regexp.MustCompile(`(?i)(<(?:[A-Za-z0-9_-]+:)?|\")(patientName|patient_name|patientDOB|patient_dob|patientId|patient_id|medicalRecordNumber|mrn|socialSecurityNumber|ssn)(>|\s|:|\"|=)`)},
	{"ssn_pattern_tagged", regexp.MustCompile(`(?i)(ssn|social.?security)[^0-9]{0,12}\d{3}-\d{2}-\d{4}`)},
}

// EnforceNonPHI scans raw freight rail payloads and rejects prohibited healthcare/PHI content.
func EnforceNonPHI(raw []byte) error {
	sample := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(sample) == 0 {
		return nil
	}
	for _, rule := range phiRules {
		if rule.re.Match(sample) {
			return fmt.Errorf("%w: prohibited healthcare/PHI marker detected (%s); railhook processes freight rail telemetry only", ErrPHIProhibited, rule.name)
		}
	}
	// If an ISA envelope declares an alphanumeric/unusual element separator, check ST<sep><hipaa><sep> explicitly.
	if len(sample) >= 106 && bytes.HasPrefix(sample, []byte("ISA")) {
		sep := sample[3]
		for _, code := range []string{"270", "271", "276", "277", "278", "834", "835", "837"} {
			needle := []byte{'S', 'T', sep, code[0], code[1], code[2], sep}
			if bytes.Contains(sample, needle) {
				return fmt.Errorf("%w: prohibited healthcare/PHI marker detected (x12_hipaa_set); railhook processes freight rail telemetry only", ErrPHIProhibited)
			}
		}
	}
	return nil
}
