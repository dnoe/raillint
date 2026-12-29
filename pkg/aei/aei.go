// Package aei decodes and encodes AAR S-918 128-bit passive RFID AEI tags
// and parses AAR S-918A wayside consist reports using exact integer arithmetic.
package aei

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrInvalidHex     = errors.New("AEI tag must be exactly 32 hex characters (128 bits)")
	ErrInvalidInitial = errors.New("equipment initial must be 1-4 uppercase ASCII letters")
	ErrInvalidNumber  = errors.New("equipment number must be 0..999999")
	ErrInvalidLength  = errors.New("equipment length must be 0..4095 decimeters")
	ErrInvalidAxles   = errors.New("axle count must be 1..32")
)

var equipmentGroupNames = map[uint8]string{
	5:  "Locomotive",
	6:  "Trailer",
	10: "Intermodal Container",
	14: "Generator Set",
	17: "Chassis",
	19: "Railcar",
	21: "End-of-Train Device (EOT)",
}

var bearingTypeNames = map[uint8]string{
	0: "Plain",
	1: "Roller",
	2: "Roller (Inboard)",
	3: "Cylindrical",
	4: "Plain Housing",
	5: "Tapered",
	6: "Cylindrical Tapered",
	7: "Reserved",
}

// Tag represents a decoded AAR S-918 128-bit passive RFID tag.
// Bit layout matches the standard AAR S-918 railcar frame:
//   - 0..4:    Equipment Group (5 bits)
//   - 5..6:    Tag Type (2 bits)
//   - 7..25:   Equipment Initial (19 bits, base-27)
//   - 26..45:  Equipment Number (20 bits)
//   - 46:      Side Indicator (1 bit: 0=Left, 1=Right)
//   - 47..55:  Length low 9 bits (combined with 94..96 high 3 bits -> 0..4095 dm)
//   - 56..59:  Axle Count high 4 bits (combined with bit 64 low 1 bit -> 1..32 axles)
//   - 60..61:  First Checksum (2 bits: sum of bits 0..59 mod 4)
//   - 62..63:  Reserved Frame Marker (2 bits, standard 0b11)
//   - 64:      Axle Count low 1 bit
//   - 65..67:  Bearing Type (3 bits)
//   - 68..71:  Platform ID (4 bits)
//   - 72..93:  Spare bits (22 bits)
//   - 94..96:  Length high 3 bits
//   - 97..117: Spare bits (21 bits)
//   - 118..123: Data Format Code (6 bits, standard railcar 0x33 / 51)
//   - 124..125: Second Checksum (2 bits: sum of bits 62..123 mod 4)
//   - 126..127: Frame Marker (2 bits, standard 0b01)
type Tag struct {
	RawHex              string `json:"raw_hex"`
	EquipmentGroup      uint8  `json:"equipment_group"`
	EquipmentGroupStr   string `json:"equipment_group_name"`
	TagType             uint8  `json:"tag_type"`
	EquipmentInitial    string `json:"equipment_initial"`
	EquipmentNumber     int64  `json:"equipment_number"`
	EquipmentID         string `json:"equipment_id"`
	Side                string `json:"side"` // Left or Right
	LengthDM            int64  `json:"length_dm"`
	LengthMM            int64  `json:"length_mm"`
	AxleCount           int64  `json:"axle_count"`
	BearingType         uint8  `json:"bearing_type"`
	BearingTypeName     string `json:"bearing_type_name"`
	PlatformID          uint8  `json:"platform_id"`
	PlatformLabel       string `json:"platform_label"`
	SpareBits           uint8  `json:"spare_bits"`
	ReservedFrameMarker uint8  `json:"reserved_frame_marker"`
	FrameMarker         uint8  `json:"frame_marker"`
	DataFormatCode      uint8  `json:"data_format_code"`
	FirstChecksum       uint8  `json:"first_checksum"`
	SecondChecksum      uint8  `json:"second_checksum"`
	ChecksumHex         string `json:"checksum_hex"`
	ChecksumValid       bool   `json:"checksum_valid"`
}

func getBits(b []byte, start, width int) uint64 {
	var val uint64
	for i := 0; i < width; i++ {
		bitIdx := start + i
		byteIdx := bitIdx / 8
		bitPos := 7 - (bitIdx % 8)
		bit := (b[byteIdx] >> uint(bitPos)) & 1
		val = (val << 1) | uint64(bit)
	}
	return val
}

func setBits(b []byte, start, width int, val uint64) {
	for i := 0; i < width; i++ {
		bitIdx := start + i
		byteIdx := bitIdx / 8
		bitPos := 7 - (bitIdx % 8)
		shift := uint(width - 1 - i)
		if ((val >> shift) & 1) == 1 {
			b[byteIdx] |= 1 << uint(bitPos)
		} else {
			b[byteIdx] &^= 1 << uint(bitPos)
		}
	}
}

func encodeInitial(mark string) (uint64, error) {
	m := strings.ToUpper(strings.TrimSpace(mark))
	if len(m) < 1 || len(m) > 4 {
		return 0, ErrInvalidInitial
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return 0, ErrInvalidInitial
		}
	}
	c0 := uint64(m[0] - 'A')
	c := [3]uint64{0, 0, 0}
	for i := 1; i < len(m); i++ {
		c[i-1] = uint64(m[i]-'A') + 1
	}
	return ((c0*27+c[0])*27+c[1])*27 + c[2], nil
}

func decodeInitial(val uint64) (string, error) {
	c3 := val % 27
	val /= 27
	c2 := val % 27
	val /= 27
	c1 := val % 27
	c0 := val / 27
	if c0 > 25 {
		return "", fmt.Errorf("%w: initial code out of range (c0=%d)", ErrInvalidInitial, c0)
	}
	out := make([]byte, 0, 4)
	out = append(out, byte('A'+c0))
	for _, cx := range []uint64{c1, c2, c3} {
		if cx > 0 && cx <= 26 {
			out = append(out, byte('A'+cx-1))
		}
	}
	return string(out), nil
}

// s918Checksum2 computes the AAR S-918 2-bit checksum over bits [start, end)
// by summing the binary bit values and keeping the rightmost two bits.
func s918Checksum2(b []byte, start, end int) uint8 {
	var sum uint64
	for bitIdx := start; bitIdx < end; bitIdx++ {
		byteIdx := bitIdx / 8
		bitPos := 7 - (bitIdx % 8)
		sum += uint64((b[byteIdx] >> uint(bitPos)) & 1)
	}
	return uint8(sum & 0x03)
}

func normalizeHex(raw string) (string, error) {
	cleaned := strings.NewReplacer(" ", "", "-", "", ":", "", "\t", "", "\n", "", "\r", "").Replace(strings.TrimSpace(raw))
	cleaned = strings.TrimPrefix(strings.ToUpper(cleaned), "0X")
	if len(cleaned) != 32 {
		return "", ErrInvalidHex
	}
	if _, err := hex.DecodeString(cleaned); err != nil {
		return "", ErrInvalidHex
	}
	return cleaned, nil
}

// DecodeHex unpacks a 128-bit (32 hex char) AAR S-918 passive RFID tag.
func DecodeHex(hex32 string) (Tag, error) {
	cleaned, err := normalizeHex(hex32)
	if err != nil {
		return Tag{}, err
	}
	b, _ := hex.DecodeString(cleaned)

	group := uint8(getBits(b, 0, 5))
	tagType := uint8(getBits(b, 5, 2))
	initCode := getBits(b, 7, 19)
	num := int64(getBits(b, 26, 20))
	sideBit := getBits(b, 46, 1)
	lenLo := getBits(b, 47, 9)
	axleHi := getBits(b, 56, 4)
	cs1 := uint8(getBits(b, 60, 2))
	resFM := uint8(getBits(b, 62, 2))
	axleLo := getBits(b, 64, 1)
	bearing := uint8(getBits(b, 65, 3))
	platID := uint8(getBits(b, 68, 4))
	spare := uint8(getBits(b, 72, 8))
	lenHi := getBits(b, 94, 3)
	formatCode := uint8(getBits(b, 118, 6))
	cs2 := uint8(getBits(b, 124, 2))
	frameMarker := uint8(getBits(b, 126, 2))

	calcCS1 := s918Checksum2(b, 0, 60)
	calcCS2 := s918Checksum2(b, 62, 124)

	mark, markErr := decodeInitial(initCode)
	if markErr != nil {
		return Tag{}, markErr
	}
	lenDM := int64((lenHi << 9) | lenLo)
	axleCount := int64(((axleHi << 1) | axleLo) + 1)

	side := "Left"
	if sideBit == 1 {
		side = "Right"
	}
	groupName := equipmentGroupNames[group]
	if groupName == "" {
		groupName = fmt.Sprintf("Group %d", group)
	}
	bearingName := bearingTypeNames[bearing]
	platLabel := "All/Single"
	if platID > 0 {
		platLabel = fmt.Sprintf("Articulated %c", 'A'+platID-1)
	}

	return Tag{
		RawHex:              cleaned,
		EquipmentGroup:      group,
		EquipmentGroupStr:   groupName,
		TagType:             tagType,
		EquipmentInitial:    mark,
		EquipmentNumber:     num,
		EquipmentID:         fmt.Sprintf("%s%d", mark, num),
		Side:                side,
		LengthDM:            lenDM,
		LengthMM:            lenDM * 100,
		AxleCount:           axleCount,
		BearingType:         bearing,
		BearingTypeName:     bearingName,
		PlatformID:          platID,
		PlatformLabel:       platLabel,
		SpareBits:           spare,
		ReservedFrameMarker: resFM,
		FrameMarker:         frameMarker,
		DataFormatCode:      formatCode,
		FirstChecksum:       cs1,
		SecondChecksum:      cs2,
		ChecksumHex:         fmt.Sprintf("%X%X", cs1, cs2),
		ChecksumValid:       cs1 == calcCS1 && cs2 == calcCS2,
	}, nil
}

// EncodeHex packs a Tag struct into a 128-bit (32 uppercase hex char) AAR S-918 tag frame.
// DataFormatCode is preserved verbatim (including explicit 0).
func EncodeHex(t Tag) (string, error) {
	if t.EquipmentGroup > 31 {
		return "", fmt.Errorf("equipment group %d out of 5-bit range", t.EquipmentGroup)
	}
	if t.TagType > 3 {
		return "", fmt.Errorf("tag type %d out of 2-bit range", t.TagType)
	}
	initCode, err := encodeInitial(t.EquipmentInitial)
	if err != nil {
		return "", err
	}
	if t.EquipmentNumber < 0 || t.EquipmentNumber > 999999 {
		return "", ErrInvalidNumber
	}
	if t.LengthDM < 0 || t.LengthDM > 4095 {
		return "", ErrInvalidLength
	}
	if t.AxleCount < 1 || t.AxleCount > 32 {
		return "", ErrInvalidAxles
	}
	if t.BearingType > 7 {
		return "", fmt.Errorf("bearing type %d out of 3-bit range", t.BearingType)
	}
	if t.PlatformID > 15 {
		return "", fmt.Errorf("platform id %d out of 4-bit range", t.PlatformID)
	}
	var sideBit uint64
	if strings.EqualFold(strings.TrimSpace(t.Side), "right") || strings.EqualFold(strings.TrimSpace(t.Side), "R") {
		sideBit = 1
	}
	resFM := t.ReservedFrameMarker
	if resFM == 0 {
		resFM = 0x03 // standard AAR S-918 bits 62..63 = 11
	}
	fm := t.FrameMarker
	if fm == 0 {
		fm = 0x01 // standard AAR S-918 bits 126..127 = 01
	}

	axleCode := uint64(t.AxleCount - 1)
	lenCode := uint64(t.LengthDM)

	b := make([]byte, 16)
	setBits(b, 0, 5, uint64(t.EquipmentGroup))
	setBits(b, 5, 2, uint64(t.TagType))
	setBits(b, 7, 19, initCode)
	setBits(b, 26, 20, uint64(t.EquipmentNumber))
	setBits(b, 46, 1, sideBit)
	setBits(b, 47, 9, lenCode&0x1FF)
	setBits(b, 56, 4, (axleCode>>1)&0x0F)
	cs1 := s918Checksum2(b, 0, 60)
	setBits(b, 60, 2, uint64(cs1))
	setBits(b, 62, 2, uint64(resFM&0x03))
	setBits(b, 64, 1, axleCode&0x01)
	setBits(b, 65, 3, uint64(t.BearingType))
	setBits(b, 68, 4, uint64(t.PlatformID))
	setBits(b, 72, 8, uint64(t.SpareBits))
	setBits(b, 94, 3, (lenCode>>9)&0x07)
	setBits(b, 118, 6, uint64(t.DataFormatCode&0x3F))
	cs2 := s918Checksum2(b, 62, 124)
	setBits(b, 124, 2, uint64(cs2))
	setBits(b, 126, 2, uint64(fm&0x03))
	return strings.ToUpper(hex.EncodeToString(b)), nil
}
