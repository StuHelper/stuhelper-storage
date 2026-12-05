package storage

import (
	"context"
	"errors"
)

const restrictedIntakeSubject = "restricted-intake"

// RestrictedIntakePolicyCapability is the release probe for database-enforced intake.
const RestrictedIntakePolicyCapability = "stuhelper-restricted-intake-policy-v1\n"

var ErrRestrictedIntakeControlUnavailable = errors.New("storage_restricted_intake_control_unavailable")

type RestrictedIntake struct {
	Revision int64 `json:"revision"`
	Paused   bool  `json:"paused"`
}

type RestrictedIntakeStatus struct {
	RestrictedIntake
	DeploymentEnabled bool `json:"deployment_enabled"`
	ControlReady      bool `json:"control_ready"`
	CanManage         bool `json:"can_manage"`
}

func readRestrictedIntake(tx Transaction, lock bool) (RestrictedIntake, error) {
	state, err := tx.RestrictedIntake(lock)
	if errors.Is(err, ErrNotFound) {
		return RestrictedIntake{}, ErrUnavailable
	}
	return state, err
}

func (s *Service) restrictedIntakeOpen(tx Transaction, lock bool) (bool, error) {
	if !s.cfg.RestrictedWrites {
		return false, nil
	}
	state, err := readRestrictedIntake(tx, lock)
	return err == nil && !state.Paused, err
}

func (s *Service) requireRestrictedIntake(tx Transaction, protection Protection) error {
	if protection.Class != "restricted" {
		return nil
	}
	open, err := s.restrictedIntakeOpen(tx, true)
	if err != nil {
		return err
	}
	if !open {
		return ErrRestrictedUnavailable
	}
	return nil
}

func (s *Service) restrictedIntakeControlReady() bool {
	return s.cfg.RestrictedIntakeControl != nil && s.cfg.RestrictedIntakeControl()
}

func (s *Service) RestrictedIntake(ctx context.Context, actor Principal) (RestrictedIntakeStatus, error) {
	var out RestrictedIntakeStatus
	if err := s.authorize(ctx, actor, "storage.admissions.read", restrictedIntakeSubject, Protection{}); err != nil {
		return out, err
	}
	manage := s.authorize(ctx, actor, "storage.admissions.manage", restrictedIntakeSubject, Protection{})
	if manage != nil && !errors.Is(manage, ErrDenied) {
		return out, manage
	}
	err := s.readTx(ctx, func(tx Transaction) error {
		var err error
		out.RestrictedIntake, err = readRestrictedIntake(tx, false)
		return err
	})
	out.CanManage = manage == nil
	out.DeploymentEnabled = s.cfg.RestrictedWrites
	out.ControlReady = s.restrictedIntakeControlReady()
	return out, err
}

func (s *Service) ReplaceRestrictedIntake(ctx context.Context, actor Principal, key string, desired RestrictedIntake) (RestrictedIntake, error) {
	var out RestrictedIntake
	guard := func(Transaction) error {
		return s.authorize(ctx, actor, "storage.admissions.manage", restrictedIntakeSubject, Protection{})
	}
	err := s.mutation(ctx, actor, "storage.restricted-intake.manage", restrictedIntakeSubject, key, desired, guard, func(tx Transaction) (any, error) {
		if desired.Revision < 0 || desired.Revision >= (1<<53)-1 {
			return nil, ErrInput
		}
		if !s.restrictedIntakeControlReady() {
			return nil, ErrRestrictedIntakeControlUnavailable
		}
		if !desired.Paused && !s.cfg.RestrictedWrites {
			return nil, ErrRestrictedUnavailable
		}
		current, err := readRestrictedIntake(tx, false)
		if err != nil {
			return nil, err
		}
		if current.Revision != desired.Revision {
			return nil, ErrConflict
		}
		if current.Paused == desired.Paused {
			return current, nil
		}
		if err := tx.UpdateRestrictedIntake(desired); err != nil {
			return nil, err
		}
		desired.Revision++
		kind := "storage.restricted_intake.resumed"
		if desired.Paused {
			kind = "storage.restricted_intake.paused"
		}
		return desired, s.emit(ctx, tx, actor, kind, restrictedIntakeSubject, desired.Revision)
	}, &out)
	return out, err
}
