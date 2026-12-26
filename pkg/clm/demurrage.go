package clm

import (
	"sort"
	"time"
)

// DemurrageOptions configures deterministic integer-only demurrage/detention math.
type DemurrageOptions struct {
	FreeTimeMinutes    int64 `json:"free_time_minutes"`     // default 2880 (48h)
	DailyRateCents     int64 `json:"daily_rate_cents"`      // default 7500 ($75.00/day)
	StaleCPThresholdMn int64 `json:"stale_cp_threshold_mn"` // default 4320 (72h)
	NowUTC             time.Time
}

// EquipmentTimeline summarizes sighting chronology, holds, and demurrage exposure for one car.
type EquipmentTimeline struct {
	EquipmentID             string   `json:"equipment_id"`
	EventCount              int      `json:"event_count"`
	FirstSeenUTC            string   `json:"first_seen_utc"`
	LastSeenUTC             string   `json:"last_seen_utc"`
	LastSightingCode        string   `json:"last_sighting_code"`
	ConstructivePlacedAtUTC string   `json:"constructive_placed_at_utc,omitempty"`
	ActualPlacedAtUTC       string   `json:"actual_placed_at_utc,omitempty"`
	ReleasedAtUTC           string   `json:"released_at_utc,omitempty"`
	DwellMinutes            int64    `json:"dwell_minutes"`
	FreeTimeMinutes         int64    `json:"free_time_minutes"`
	ChargeableMinutes       int64    `json:"chargeable_minutes"`
	BillableDays            int64    `json:"billable_days"`
	EstimatedDemurrageCents int64    `json:"estimated_demurrage_cents"`
	BadOrderActive          bool     `json:"bad_order_active"`
	NoBillHoldActive        bool     `json:"no_bill_hold_active"`
	Flags                   []string `json:"flags,omitempty"`
}

// TimelineReport aggregates demurrage exposure and alerts across a CLM batch.
type TimelineReport struct {
	EquipmentCount      int                 `json:"equipment_count"`
	TotalDemurrageCents int64               `json:"total_demurrage_cents"`
	BadOrderCount       int                 `json:"bad_order_count"`
	NoBillHoldCount     int                 `json:"no_bill_hold_count"`
	OutOfOrderCount     int                 `json:"out_of_order_count"`
	DuplicateCount      int                 `json:"duplicate_count"`
	FreeTimeMinutes     int64               `json:"free_time_minutes"`
	DailyRateCents      int64               `json:"daily_rate_cents"`
	Timelines           []EquipmentTimeline `json:"timelines"`
}

// AnalyzeTimeline computes deterministic demurrage clocks and exception alerts.
func AnalyzeTimeline(records []Record, opts DemurrageOptions) TimelineReport {
	freeMin := opts.FreeTimeMinutes
	if freeMin <= 0 {
		freeMin = 2880 // 48 hours
	}
	rateCents := opts.DailyRateCents
	if rateCents < 0 {
		rateCents = 0
	} else if rateCents == 0 {
		rateCents = 7500 // $75/day default
	}
	staleCP := opts.StaleCPThresholdMn
	if staleCP <= 0 {
		staleCP = 4320 // 72 hours
	}

	type stamped struct {
		rec Record
		ts  time.Time
		idx int
	}
	grouped := make(map[string][]stamped)
	for i, r := range records {
		t, err := time.Parse(time.RFC3339, r.TimestampUTC)
		if err != nil {
			continue
		}
		grouped[r.EquipmentID] = append(grouped[r.EquipmentID], stamped{rec: r, ts: t.UTC(), idx: i})
	}

	keys := make([]string, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	rep := TimelineReport{
		FreeTimeMinutes: freeMin,
		DailyRateCents:  rateCents,
		Timelines:       make([]EquipmentTimeline, 0, len(keys)),
	}

	for _, eq := range keys {
		items := grouped[eq]
		outOfOrder := false
		for i := 1; i < len(items); i++ {
			if items[i].ts.Before(items[i-1].ts) {
				outOfOrder = true
				break
			}
		}
		sort.SliceStable(items, func(i, j int) bool {
			return items[i].ts.Before(items[j].ts)
		})

		tl := EquipmentTimeline{
			EquipmentID:      eq,
			EventCount:       len(items),
			FirstSeenUTC:     items[0].ts.Format(time.RFC3339),
			LastSeenUTC:      items[len(items)-1].ts.Format(time.RFC3339),
			LastSightingCode: items[len(items)-1].rec.SightingCode,
			FreeTimeMinutes:  freeMin,
		}
		flagSet := make(map[string]bool)
		addFlag := func(f string) {
			if !flagSet[f] {
				flagSet[f] = true
				tl.Flags = append(tl.Flags, f)
			}
		}
		if outOfOrder {
			addFlag("OUT_OF_ORDER_TIMESTAMPS")
			rep.OutOfOrderCount++
		}

		seenKey := make(map[string]bool)
		var cpTime, apTime, relTime time.Time
		hasCP, hasAP, hasRel := false, false, false

		for _, it := range items {
			dk := it.rec.SightingCode + "|" + it.rec.TimestampUTC + "|" + it.rec.SPLC
			if seenKey[dk] {
				addFlag("DUPLICATE_SIGHTING")
				rep.DuplicateCount++
				continue
			}
			seenKey[dk] = true

			switch it.rec.SightingCode {
			case "Y", "C": // Constructive Placement
				if !hasCP {
					cpTime = it.ts
					hasCP = true
					tl.ConstructivePlacedAtUTC = it.ts.Format(time.RFC3339)
				}
			case "Z", "X": // Actual Placement
				if !hasAP {
					apTime = it.ts
					hasAP = true
					tl.ActualPlacedAtUTC = it.ts.Format(time.RFC3339)
				}
			case "R", "W", "P", "E", "U": // Release
				if hasCP || hasAP {
					relTime = it.ts
					hasRel = true
					tl.ReleasedAtUTC = it.ts.Format(time.RFC3339)
				}
			case "B": // Bad order
				tl.BadOrderActive = true
			case "F": // Released from bad order
				tl.BadOrderActive = false
			case "N": // No-bill hold
				tl.NoBillHoldActive = true
			case "L":
				if tl.NoBillHoldActive {
					tl.NoBillHoldActive = false
				}
			}
		}

		if tl.BadOrderActive {
			addFlag("BAD_ORDER_ACTIVE")
			rep.BadOrderCount++
		}
		if tl.NoBillHoldActive {
			addFlag("NO_BILL_HOLD")
			rep.NoBillHoldCount++
		}

		clockStart := time.Time{}
		if hasCP {
			clockStart = cpTime
		} else if hasAP {
			clockStart = apTime
		}
		if !clockStart.IsZero() {
			clockEnd := items[len(items)-1].ts
			if hasRel {
				clockEnd = relTime
			} else if !opts.NowUTC.IsZero() && opts.NowUTC.After(clockEnd) {
				clockEnd = opts.NowUTC.UTC()
			}
			if clockEnd.After(clockStart) {
				tl.DwellMinutes = int64(clockEnd.Sub(clockStart) / time.Minute)
			}
			if hasCP && !hasAP && !hasRel && tl.DwellMinutes >= staleCP {
				addFlag("STALE_CONSTRUCTIVE_PLACEMENT")
			}
			if tl.DwellMinutes > freeMin {
				tl.ChargeableMinutes = tl.DwellMinutes - freeMin
				// Ceiling division to whole billable days (1440 min/day)
				tl.BillableDays = (tl.ChargeableMinutes + 1439) / 1440
				tl.EstimatedDemurrageCents = tl.BillableDays * rateCents
				rep.TotalDemurrageCents += tl.EstimatedDemurrageCents
			}
		}
		rep.Timelines = append(rep.Timelines, tl)
	}
	rep.EquipmentCount = len(rep.Timelines)
	return rep
}
