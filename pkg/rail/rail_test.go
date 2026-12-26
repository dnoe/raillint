package rail

import (
	"errors"
	"testing"

	"github.com/dnoe/raillint/pkg/aei"
	"github.com/dnoe/raillint/pkg/evn"
	"github.com/dnoe/raillint/pkg/teltsi"
)

func TestInspectAutoDetect(t *testing.T) {
	tagHex, _ := aei.EncodeHex(aei.Tag{EquipmentGroup: 19, EquipmentInitial: "CSXT", EquipmentNumber: 55100, LengthDM: 175, AxleCount: 4})
	if rep, err := Inspect([]byte(tagHex), InspectOptions{}); err != nil || !rep.OK || rep.Format != "aei_tag" {
		t.Fatalf("AEI tag inspect failed: %v %+v", err, rep)
	}
	cd, _ := evn.ComputeCheckDigit("31804950001")
	if rep, err := Inspect([]byte("31 80 4950 001-"+string(cd)), InspectOptions{}); err != nil || !rep.OK || rep.Format != "evn" {
		t.Fatalf("EVN inspect failed: %v %+v", err, rep)
	}
	if _, err := Inspect([]byte(`<!DOCTYPE x><TrainCompositionMessage/>`), InspectOptions{}); !errors.Is(err, teltsi.ErrXXEForbidden) {
		t.Fatalf("expected XXE error, got %v", err)
	}
}
