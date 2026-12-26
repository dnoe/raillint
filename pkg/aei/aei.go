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
	ErrInvalidAxles   = errors.New("axle count must be 1..16")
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
type Tag struct {
	RawHex            string `json:"raw_hex"`
	EquipmentGroup    uint8  `json:"equipment_group"`
	EquipmentGroupStr string `json:"equipment_group_name"`
	TagType           uint8  `json:"tag_type"`
	EquipmentInitial  string `json:"equipment_initial"`
	EquipmentNumber   int64  `json:"equipment_number"`
	EquipmentID       string `json:"equipment_id"`
	Side              string `json:"side"` // Left or Right
	LengthDM          int64  `json:"length_dm"`
	LengthMM          int64  `json:"length_mm"`
	AxleCount         int64  `json:"axle_count"`
	BearingType       uint8  `json:"bearing_type"`
	BearingTypeName   string `json:"bearing_type_name"`
	PlatformID        uint8  `json:"platform_id"`
	PlatformLabel     string `json:"platform_label"`
	SpareBits         uint8  `json:"spare_bits"`
	FrameMarker       uint8  `json:"frame_marker"`
	DataFormatCode    uint8  `json:"data_format_code"`
	ChecksumHex       string `json:"checksum_hex"`
	ChecksumValid     bool   `json:"checksum_valid"`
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

func decodeInitial(val uint64) string {
	c3 := val % 27
	val /= 27
	c2 := val % 27
	val /= 27
	c1 := val % 27
	c0 := val / 27
	if c0 > 25 {
		c0 = 25
	}
	out := make([]byte, 0, 4)
	out = append(out, byte('A'+c0))
	for _, cx := range []uint64{c1, c2, c3} {
		if cx > 0 && cx <= 26 {
			out = append(out, byte('A'+cx-1))
		}
	}
	return string(out)
}

// simpleFrameChecksum computes a deterministic 16-bit XOR/CRC-like check over bytes 0..13 (bits 0..111).
func frameChecksum16(b []byte) uint16 {
	var crc uint16 = 0xFFFF
	for i := 0; i < 14; i++ {
		crc ^= uint16(b[i]) << 8
		for j := 0; j < 8; j++ {
			if (crc & 0x8000) != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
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
	lenDM := int64(getBits(b, 47, 12))
	axleCode := int64(getBits(b, 59, 4))
	bearing := uint8(getBits(b, 63, 3))
	platID := uint8(getBits(b, 66, 4))
	spare := uint8(getBits(b, 70, 8))
	frameMarker := uint8(getBits(b, 78, 2))
	formatCode := uint8(getBits(b, 80, 6))
	storedCRC := uint16(getBits(b, 112, 16))
	calcCRC := frameChecksum16(b)

	mark := decodeInitial(initCode)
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
		RawHex:            cleaned,
		EquipmentGroup:    group,
		EquipmentGroupStr: groupName,
		TagType:           tagType,
		EquipmentInitial:  mark,
		EquipmentNumber:   num,
		EquipmentID:       fmt.Sprintf("%s%d", mark, num),
		Side:              side,
		LengthDM:          lenDM,
		LengthMM:          lenDM * 100,
		AxleCount:         axleCode + 1,
		BearingType:       bearing,
		BearingTypeName:   bearingName,
		PlatformID:        platID,
		PlatformLabel:     platLabel,
		SpareBits:         spare,
		FrameMarker:       frameMarker,
		DataFormatCode:    formatCode,
		ChecksumHex:       fmt.Sprintf("%04X", storedCRC),
		ChecksumValid:     storedCRC == calcCRC,
	}, nil
}

// EncodeHex packs a Tag struct into a 128-bit (32 uppercase hex char) AAR S-918 tag frame.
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
	if t.AxleCount < 1 || t.AxleCount > 16 {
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
	formatCode := t.DataFormatCode
	if formatCode == 0 {
		formatCode = 51 // 0x33 default
	}

	b := make([]byte, 16)
	setBits(b, 0, 5, uint64(t.EquipmentGroup))
	setBits(b, 5, 2, uint64(t.TagType))
	setBits(b, 7, 19, initCode)
	setBits(b, 26, 20, uint64(t.EquipmentNumber))
	setBits(b, 46, 1, sideBit)
	setBits(b, 47, 12, uint64(t.LengthDM))
	setBits(b, 59, 4, uint64(t.AxleCount-1))
	setBits(b, 63, 3, uint64(t.BearingType))
	setBits(b, 66, 4, uint64(t.PlatformID))
	setBits(b, 70, 8, uint64(t.SpareBits))
	setBits(b, 78, 2, uint64(t.FrameMarker&0x03))
	setBits(b, 80, 6, uint64(formatCode&0x3F))
	crc := frameChecksum16(b)
	setBits(b, 112, 16, uint64(crc))
	return strings.ToUpper(hex.EncodeToString(b)), nil
}
