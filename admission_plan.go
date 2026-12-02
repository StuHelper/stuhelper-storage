package storage

import (
	"math"
	"slices"
	"time"
)

const (
	firstStage uint8 = 1 << iota
	secondStage
	bothStages = firstStage | secondStage
)

type admissionStage struct {
	protection       Protection
	size             int64
	publish          int
	existing         int
	existingCOS      bool
	ordinaryInFlight bool
	copies           map[string]Replica
}

type admissionFit struct {
	writable   uint8
	selectable uint8
	fitsBoth   bool
}

type admissionSelection [2][]int

// The registry has one instance per provider account. Classify each account by
// which stages fit and whether both fit together, then allocate the competing
// slots after all independent slots. No account combinations need enumeration.
func planAdmission(instances []Instance, stages []admissionStage, now time.Time) (admissionSelection, Intake) {
	fits, fallback := fitAdmission(instances, stages, now, false)
	selected, found := selectAdmission(fits, fallback, stages)
	intake := Intake{Mode: "bhpan", ContributionAccounts: len(instances)}
	for n, stage := range stages {
		available := 0
		for idx, fit := range fits {
			if idx != fallback && fit.writable&(1<<n) != 0 &&
				(fit.fitsBoth || !slices.Contains(selected[1-n], idx)) {
				available++
			}
		}
		intake.ContributionAccounts = min(intake.ContributionAccounts, available)
		if stage.existingCOS || slices.Contains(selected[n], fallback) {
			if stage.existing+len(selected[n]) == 1 {
				intake.Mode = "cos_only"
			} else if intake.Mode == "bhpan" {
				intake.Mode = "mixed"
			}
		}
	}
	if !found {
		intake.Mode = "paused"
		intake.Reason = ErrReplicaShortage.Error()
		potential, fallback := fitAdmission(instances, stages, now, true)
		if _, feasible := selectAdmission(potential, fallback, stages); feasible {
			intake.Reason = ErrReplicaSpace.Error()
		}
	}
	return selected, intake
}

func fitAdmission(instances []Instance, stages []admissionStage, now time.Time, ignoreBudget bool) ([]admissionFit, int) {
	fits := make([]admissionFit, len(instances))
	fallback := -1
	for n, i := range instances {
		if i.IsFallback() {
			fallback = n // The instance registry allows only one COS budget.
		}
		if !i.currentPlacementQuota(now) {
			continue
		}
		budget := i.writeBudget()
		if ignoreBudget {
			budget = math.MaxInt64
		}
		fit := admissionFit{fitsBoth: len(stages) == 2 && budget >= stages[0].size+stages[1].size}
		for j, stage := range stages {
			if budget >= stage.size && i.Allows(stage.protection, now) {
				fit.writable |= 1 << j
				copy := stage.copies[i.ID]
				if copy.ID == "" || copy.State == "deleted" {
					fit.selectable |= 1 << j
				}
			}
		}
		fits[n] = fit
	}
	return fits, fallback
}

func selectAdmission(fits []admissionFit, fallback int, stages []admissionStage) (admissionSelection, bool) {
	// Prefer reaching every threshold, then minimize new COS copies. Within
	// those priorities, prefer ordinary placement and full redundancy for the
	// initial stage.
	stageMasks := [...]uint8{0, secondStage, firstStage, bothStages}
	active := uint8(1<<len(stages)) - 1
	for _, singleCOS := range stageMasks {
		if singleCOS&^active != 0 {
			continue
		}
		for _, addCOS := range stageMasks {
			if addCOS != 0 && (fallback < 0 || addCOS&^fits[fallback].selectable != 0 ||
				addCOS == bothStages && !fits[fallback].fitsBoth) {
				continue
			}
			var needed [2]int
			for n, stage := range stages {
				needed[n] = stage.ordinaryNeeded(singleCOS&(1<<n) != 0, addCOS&(1<<n) != 0)
			}
			selected, found := selectOrdinary(fits, fallback, needed, singleCOS)
			if found {
				for n := range stages {
					if addCOS&(1<<n) != 0 {
						selected[n] = append(selected[n], fallback)
					}
				}
				return selected, true
			}
		}
	}
	return admissionSelection{}, false
}

func (s admissionStage) ordinaryNeeded(singleCOS, addCOS bool) int {
	if singleCOS {
		if s.publish == 2 && !s.ordinaryInFlight {
			switch {
			case s.existing == 0 && addCOS:
				return 0
			case s.existing == 1 && s.existingCOS && !addCOS:
				return 0
			}
		}
		return -1
	}
	needed := max(0, s.publish-s.existing)
	if addCOS {
		needed--
	}
	return needed
}

func selectOrdinary(fits []admissionFit, fallback int, needed [2]int, singleCOS uint8) (admissionSelection, bool) {
	var independent [2][]int
	var shared []int
	var selected admissionSelection
	for n, fit := range fits {
		if n == fallback {
			continue
		}
		// COS-only requires exhausting any ordinary quota that would otherwise
		// fit that stage. Only a reservation for the other stage can do so.
		switch fit.writable & singleCOS {
		case bothStages:
			return admissionSelection{}, false
		case firstStage:
			if fit.fitsBoth || fit.selectable&secondStage == 0 {
				return admissionSelection{}, false
			}
			selected[1] = append(selected[1], n)
		case secondStage:
			if fit.fitsBoth || fit.selectable&firstStage == 0 {
				return admissionSelection{}, false
			}
			selected[0] = append(selected[0], n)
		default:
			if fit.selectable == bothStages && !fit.fitsBoth {
				shared = append(shared, n)
				continue
			}
			for stage := range needed {
				if fit.selectable&(1<<stage) != 0 {
					independent[stage] = append(independent[stage], n)
				}
			}
		}
	}
	// Independent reservations consume no quota the other stage needs.
	// The remaining slots compete for a single interchangeable shared pool.
	for stage, count := range needed {
		remaining := count - len(selected[stage])
		if remaining < 0 || remaining > len(independent[stage])+len(shared) {
			return admissionSelection{}, false
		}
		free := min(remaining, len(independent[stage]))
		selected[stage] = append(selected[stage], independent[stage][:free]...)
		extra := remaining - free
		selected[stage] = append(selected[stage], shared[:extra]...)
		shared = shared[extra:]
	}
	return selected, true
}
