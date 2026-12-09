package storage

import (
	"context"
	"maps"
	"slices"
	"time"
)

// reserveMinimum reserves every stage against the same locked capacity ledger.
// Ingest claims the first held replica, then schedules the remaining copies.
func (s *Service) reserveMinimum(tx Transaction, marginFloor int64, objects ...Object) error {
	copies := make([][]Replica, len(objects))
	for n, o := range objects {
		if o.State == "deleting" || o.State == "deleted" {
			return ErrConflict
		}
		var err error
		copies[n], err = tx.Replicas(o.ID)
		if err != nil {
			return err
		}
	}
	candidates, instances, err := lockCandidateInstances(tx, copies...)
	if err != nil {
		return err
	}
	now := s.now()
	stages := make([]admissionStage, len(objects))
	for n, o := range objects {
		stage := admissionStage{protection: o.Protection, size: o.storedBytes(), publish: o.Policy.Publish, copies: make(map[string]Replica, len(copies[n]))}
		for _, r := range copies[n] {
			i := instances[r.InstanceID]
			stage.copies[i.ID] = r
			if healthyVerifiedReplica(r, o, i, now, s.cfg.VerificationAge) || reservationUsable(r, o, applySafetyMarginFloor(i, marginFloor), now) {
				stage.existing++
				stage.existingCOS = stage.existingCOS || i.IsFallback()
			}
			stage.ordinaryInFlight = stage.ordinaryInFlight || ordinaryReservationActive(r, o, i, now)
		}
		stages[n] = stage
	}
	selected, intake := planAdmission(applySafetyMarginFloorSlice(candidates, marginFloor), stages, now)
	if intake.Reason != "" {
		return intakeError(intake.Reason)
	}
	for n, o := range objects {
		for _, idx := range selected[n] {
			i := &candidates[idx]
			if _, err := reserveReplica(tx, o, i, stages[n].copies[i.ID].ID, "held"); err != nil {
				return err
			}
		}
	}
	return nil
}

// An ordinary write whose outcome is still pending blocks the one-copy COS
// exception until the reservation is resolved.
func ordinaryReservationActive(r Replica, o Object, i Instance, now time.Time) bool {
	return r.Reserved && r.State != "deleted" && r.State != "cleanup" && !i.IsFallback() &&
		i.currentPlacementQuota(now) && i.Allows(o.Protection, now) && i.CredentialRevision == r.CredentialRevision
}

func reservationUsable(r Replica, o Object, i Instance, now time.Time) bool {
	if r.State != "held" && r.State != "reserved" && r.State != "writing" {
		return false
	}
	if !r.Reserved || r.ObjectRevision != o.Revision || r.CredentialRevision != i.CredentialRevision ||
		r.InstanceRevision != i.Revision || r.Size != o.storedBytes() || i.Reserved < r.Size {
		return false
	}
	i.Reserved -= r.Size
	return i.CanWrite(o.Protection, o.storedBytes(), now)
}

func (s *Service) firstIngestReplica(tx Transaction, marginFloor int64, o Object) (Replica, bool, error) {
	replicas, err := tx.Replicas(o.ID)
	if err != nil {
		return Replica{}, false, err
	}
	// Ingest replay acknowledges already stored immutable bytes. Read and
	// publication decisions independently check the verification age.
	for _, r := range replicas {
		if r.State == "healthy" && r.ObjectRevision == o.Revision {
			return Replica{}, true, nil
		}
	}
	var first Replica
	fallback := true
	for _, r := range replicas {
		if r.State == "deleted" {
			continue
		}
		i, err := tx.Instance(r.InstanceID)
		if err != nil {
			return Replica{}, false, err
		}
		if r.State != "held" {
			return Replica{}, false, ErrConflict
		}
		if !reservationUsable(r, o, applySafetyMarginFloor(i, marginFloor), s.now()) {
			return Replica{}, false, ErrCapacity
		}
		if first.ID == "" || fallback && !i.IsFallback() {
			first = r
			fallback = i.IsFallback()
		}
	}
	if first.ID != "" {
		return first, false, nil
	}
	planned, err := s.plan(tx, marginFloor, o, 1)
	if err != nil {
		return Replica{}, false, err
	}
	if len(planned) == 0 {
		return Replica{}, false, ErrCapacity
	}
	return planned[0], false, nil
}

func (s *Service) scheduleHeld(tx Transaction, o Object) error {
	replicas, err := tx.Replicas(o.ID)
	if err != nil {
		return err
	}
	for _, r := range replicas {
		if r.State != "held" {
			continue
		}
		if err := s.enqueue(tx, o.ID, r.ID, "replicate"); err != nil {
			return err
		}
	}
	return nil
}

type Intake struct {
	Mode                 string `json:"mode"`
	Reason               string `json:"reason,omitempty"`
	ContributionAccounts int    `json:"contribution_accounts"`
}

type intakeError string

func (e intakeError) Error() string { return string(e) }
func (e intakeError) Unwrap() error { return ErrCapacity }

const ErrReplicaShortage intakeError = "storage_replica_shortage"
const ErrReplicaSpace intakeError = "storage_replica_space"

// CheckPlacement estimates a new upload without claiming space. It models
// simultaneous source and destination allocations. Create performs the locked
// reservation and can also reuse matching verified physical content.
func (s *Service) CheckPlacement(ctx context.Context, p Principal, protections []Protection, size int64) (Intake, error) {
	if size < 1 || size > s.cfg.MaxObjectSize || len(protections) < 1 || len(protections) > 2 {
		return Intake{}, ErrInput
	}
	for _, protection := range protections {
		if !protection.Valid() {
			return Intake{}, ErrInput
		}
		if err := s.authorize(ctx, p, "storage.objects.create", "", protection); err != nil {
			return Intake{}, err
		}
	}
	if len(protections) == 2 && protections[0] == protections[1] {
		protections = protections[:1]
	}
	stages := make([]admissionStage, 0, len(protections))
	restricted := false
	for _, protection := range protections {
		restricted = restricted || protection.Class == "restricted"
		stages = append(stages, admissionStage{
			protection: protection, size: storedSize(protection, size), publish: DefaultPolicy().Publish,
		})
	}
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return Intake{}, err
	}
	var result Intake
	err = s.readTx(ctx, func(tx Transaction) error {
		if restricted {
			open, err := s.restrictedIntakeOpen(tx, false)
			if err != nil {
				return err
			}
			if !open {
				result = Intake{Mode: "paused", Reason: ErrRestrictedUnavailable.Error()}
				return nil
			}
		}
		candidates, err := tx.Instances(100, "")
		if err != nil {
			return err
		}
		_, result = planAdmission(applySafetyMarginFloorSlice(candidates, marginFloor), stages, s.now())
		return nil
	})
	return result, err
}

type SchoolIntake struct {
	Scope                string `json:"scope"`
	Class                string `json:"class"`
	Mode                 string `json:"mode"`
	ContributionAccounts int    `json:"contribution_accounts"`
	MaxFileBytes         int64  `json:"max_file_bytes"`
	Reason               string `json:"reason,omitempty"`
}

// The maximum physical file size is bounded by either a pair of independent
// contribution budgets or a COS budget. Multi-stage uploads check the joint peak.
func (s *Service) schoolIntake(instances []Instance, now time.Time, restrictedOpen bool) []SchoolIntake {
	scopes := map[string]bool{}
	for _, scope := range s.cfg.IntakeScopes {
		scopes[scope] = true
	}
	for _, i := range instances {
		for _, a := range i.Admissions {
			scopes[a.Scope] = true
		}
	}
	out := []SchoolIntake{}
	for _, scope := range slices.Sorted(maps.Keys(scopes)) {
		for _, class := range []string{"public", "quarantine", "restricted"} {
			p := Protection{Class: class, Scope: scope, Public: class == "public"}
			if class == "restricted" && !restrictedOpen {
				out = append(out, SchoolIntake{Scope: scope, Class: class, Mode: "paused", Reason: ErrRestrictedUnavailable.Error()})
				continue
			}
			oneByte := storedSize(p, 1)
			_, state := planAdmission(instances, []admissionStage{{protection: p, size: oneByte, publish: DefaultPolicy().Publish}}, now)
			var largest, second, cosBudget int64
			for _, i := range instances {
				if !i.CanWrite(p, oneByte, now) {
					continue
				}
				budget := logicalBudget(p, i.writeBudget())
				if i.IsFallback() {
					cosBudget = budget
					continue
				}
				if budget >= largest {
					largest, second = budget, largest
				} else if budget > second {
					second = budget
				}
			}
			out = append(out, SchoolIntake{scope, class, state.Mode, state.ContributionAccounts, min(s.cfg.MaxObjectSize, max(second, cosBudget)), state.Reason})
		}
	}
	return out
}
