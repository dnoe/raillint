package clm

import (
	"sort"
	"strings"
	"time"
)

// DemurrageOptions configures deterministic integer-only demurrage/detention math.
type DemurrageOptions struct {
	FreeTimeMinutes    int64 `json:"free_time_minutes"`     // default 2880 (48h)
	DailyRateCents     int64 `json:"daily_rate_cents"`      // default 7500 ($75.00/day)
	StaleCPThresholdMn int64 `json:"stale_cp_threshold_mn"` // default 4320 (72h)
	ExcludeBadOrder    bool  `json:"exclude_bad_order,omitempty"`
	NoDefaults         bool  `json:"-"`
	NowUTC             time.Time
}

// DemurrageCycle tracks a single placement-to-release demurrage cycle for a railcar.
type DemurrageCycle struct {
	ConstructivePlacedAtUTC string `json:"constructive_placed_at_utc,omitempty"`
	ActualPlacedAtUTC       string `json:"actual_placed_at_utc,omitempty"`
	ReleasedAtUTC           string `json:"released_at_utc,omitempty"`
	DwellMinutes            int64  `json:"dwell_minutes"`
	BadOrderPausedMinutes   int64  `json:"bad_order_paused_minutes,omitempty"`
	ChargeableMinutes       int64  `json:"chargeable_minutes"`
	BillableDays            int64  `json:"billable_days"`
	EstimatedDemurrageCents int64  `json:"estimated_demurrage_cents"`
}

// EquipmentTimeline summarizes sighting chronology, holds, and demurrage exposure for one car.
type EquipmentTimeline struct {
	EquipmentID             string           `json:"equipment_id"`
	EventCount              int              `json:"event_count"`
	FirstSeenUTC            string           `json:"first_seen_utc"`
	LastSeenUTC             string           `json:"last_seen_utc"`
	LastSightingCode        string           `json:"last_sighting_code"`
	ConstructivePlacedAtUTC string           `json:"constructive_placed_at_utc,omitempty"`
	ActualPlacedAtUTC       string           `json:"actual_placed_at_utc,omitempty"`
	ReleasedAtUTC           string           `json:"released_at_utc,omitempty"`
	DwellMinutes            int64            `json:"dwell_minutes"`
	BadOrderPausedMinutes   int64            `json:"bad_order_paused_minutes,omitempty"`
	FreeTimeMinutes         int64            `json:"free_time_minutes"`
	ChargeableMinutes       int64            `json:"chargeable_minutes"`
	BillableDays            int64            `json:"billable_days"`
	EstimatedDemurrageCents int64            `json:"estimated_demurrage_cents"`
	BadOrderActive          bool             `json:"bad_order_active"`
	NoBillHoldActive        bool             `json:"no_bill_hold_active"`
	Cycles                  []DemurrageCycle `json:"cycles,omitempty"`
	Flags                   []string         `json:"flags,omitempty"`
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

// AnalyzeTimeline computes deterministic demurrage clocks per placement cycle and exception alerts.
func AnalyzeTimeline(records []Record, opts DemurrageOptions) TimelineReport {
	freeMin := opts.FreeTimeMinutes
	rateCents := opts.DailyRateCents
	staleCP := opts.StaleCPThresholdMn
	if !opts.NoDefaults && freeMin == 0 && rateCents == 0 && staleCP == 0 {
		freeMin = 2880 // 48 hours
		rateCents = 7500
		staleCP = 4320 // 72 hours
	} else {
		if freeMin < 0 {
			freeMin = 0
		}
		if rateCents < 0 {
			rateCents = 0
		}
		if staleCP <= 0 {
			staleCP = 4320
		}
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
		var cpTime, apTime, relTime, boStart time.Time
		var boPausedMin int64
		hasCP, hasAP, hasRel, boInCycle := false, false, false, false

		finalizeCycle := func(endTime time.Time, released bool) {
			clockStart := time.Time{}
			if hasCP {
				clockStart = cpTime
			} else if hasAP {
				clockStart = apTime
			}
			if clockStart.IsZero() {
				return
			}
			paused := boPausedMin
			if boInCycle && endTime.After(boStart) {
				paused += int64(endTime.Sub(boStart) / time.Minute)
			}
			dwell := int64(0)
			if endTime.After(clockStart) {
				dwell = int64(endTime.Sub(clockStart) / time.Minute)
			}
			if paused > dwell {
				paused = dwell
			}
			if hasCP && !hasAP && !released && dwell >= staleCP {
				addFlag("STALE_CONSTRUCTIVE_PLACEMENT")
			}
			effDwell := dwell
			if opts.ExcludeBadOrder {
				effDwell = dwell - paused
				if effDwell < 0 {
					effDwell = 0
				}
			}
			cyc := DemurrageCycle{
				DwellMinutes:          dwell,
				BadOrderPausedMinutes: paused,
			}
			if hasCP {
				cyc.ConstructivePlacedAtUTC = cpTime.Format(time.RFC3339)
			}
			if hasAP {
				cyc.ActualPlacedAtUTC = apTime.Format(time.RFC3339)
			}
			if released {
				cyc.ReleasedAtUTC = endTime.Format(time.RFC3339)
			}
			if effDwell > freeMin {
				cyc.ChargeableMinutes = effDwell - freeMin
				cyc.BillableDays = (cyc.ChargeableMinutes + 1439) / 1440
				cyc.EstimatedDemurrageCents = cyc.BillableDays * rateCents
			}
			tl.Cycles = append(tl.Cycles, cyc)
			tl.DwellMinutes += cyc.DwellMinutes
			tl.BadOrderPausedMinutes += cyc.BadOrderPausedMinutes
			tl.ChargeableMinutes += cyc.ChargeableMinutes
			tl.BillableDays += cyc.BillableDays
			tl.EstimatedDemurrageCents += cyc.EstimatedDemurrageCents
			rep.TotalDemurrageCents += cyc.EstimatedDemurrageCents
		}

		for _, it := range items {
			dk := it.rec.SightingCode + "|" + it.rec.TimestampUTC + "|" + it.rec.SPLC + "|" + strings.ToUpper(it.rec.LoadStatus) + "|" + strings.ToUpper(it.rec.City)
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
					if tl.BadOrderActive && !boInCycle {
						boStart = it.ts
						boInCycle = true
					}
				}
			case "Z", "X": // Actual Placement
				if !hasAP {
					apTime = it.ts
					hasAP = true
					tl.ActualPlacedAtUTC = it.ts.Format(time.RFC3339)
					if tl.BadOrderActive && !boInCycle {
						boStart = it.ts
						boInCycle = true
					}
				}
			case "R", "W", "P", "U": // Actual release (excludes E empty in-transit movement)
				if hasCP || hasAP {
					relTime = it.ts
					hasRel = true
					tl.ReleasedAtUTC = it.ts.Format(time.RFC3339)
					finalizeCycle(relTime, true)
					cpTime, apTime, relTime, boStart = time.Time{}, time.Time{}, time.Time{}, time.Time{}
					hasCP, hasAP, hasRel, boInCycle = false, false, false, false
					boPausedMin = 0
				}
			case "B": // Bad order
				if !tl.BadOrderActive {
					tl.BadOrderActive = true
					if hasCP || hasAP {
						boStart = it.ts
						boInCycle = true
					}
				}
			case "F": // Released from bad order
				if tl.BadOrderActive {
					tl.BadOrderActive = false
					if boInCycle && it.ts.After(boStart) {
						boPausedMin += int64(it.ts.Sub(boStart) / time.Minute)
					}
					boInCycle = false
					boStart = time.Time{}
				}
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

		// Close any open final placement cycle.
		if (hasCP || hasAP) && !hasRel {
			clockEnd := items[len(items)-1].ts
			if !opts.NowUTC.IsZero() && opts.NowUTC.After(clockEnd) {
				clockEnd = opts.NowUTC.UTC()
			}
			finalizeCycle(clockEnd, false)
		}

		rep.Timelines = append(rep.Timelines, tl)
	}
	rep.EquipmentCount = len(rep.Timelines)
	return rep
}
