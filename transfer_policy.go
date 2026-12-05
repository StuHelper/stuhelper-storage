package storage

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const (
	TransferPolicyCapability = "storage.operations.transfer-policy.manage"
	transferPolicySubject    = "account-transfer-policy"
)

type TransferPolicy struct {
	Revision              int64 `json:"revision"`
	AccountTransfers      int   `json:"account_transfers"`
	AccountBytesPerSecond int64 `json:"account_bytes_per_second"`
}

type TransferPolicyLimits struct {
	AccountTransfers             int   `json:"account_transfers"`
	AccountBytesPerSecond        int64 `json:"account_bytes_per_second"`
	MinimumBytesPerSecondPerSlot int64 `json:"minimum_bytes_per_second_per_slot"`
}

type TransferPolicyStatus struct {
	Policy TransferPolicy       `json:"policy"`
	Limits TransferPolicyLimits `json:"limits"`
}

func (s *Service) transferPolicyLimits() TransferPolicyLimits {
	bytes := 2 * s.cfg.MaxObjectSize
	seconds := int64(s.cfg.Lease / time.Second)
	return TransferPolicyLimits{
		AccountTransfers:             min(s.cfg.AccountTransfers, s.cfg.ParallelTransfers),
		AccountBytesPerSecond:        min(s.cfg.AccountBytesPerSecond, s.cfg.BytesPerSecond, (1<<53)-1),
		MinimumBytesPerSecondPerSlot: (bytes + seconds - 1) / seconds,
	}
}

func (s *Service) readTransferPolicy(tx Transaction) (TransferPolicyStatus, error) {
	limits := s.transferPolicyLimits()
	policy, err := tx.TransferPolicy()
	if errors.Is(err, ErrNotFound) {
		policy = TransferPolicy{AccountTransfers: limits.AccountTransfers, AccountBytesPerSecond: limits.AccountBytesPerSecond}
	} else if err != nil {
		return TransferPolicyStatus{}, err
	}
	// A deployment may tighten its hard caps independently of the last revision.
	policy.AccountTransfers = min(policy.AccountTransfers, limits.AccountTransfers)
	policy.AccountBytesPerSecond = min(policy.AccountBytesPerSecond, limits.AccountBytesPerSecond)
	return TransferPolicyStatus{Policy: policy, Limits: limits}, nil
}

func (s *Service) TransferPolicy(ctx context.Context, p Principal) (out TransferPolicyStatus, err error) {
	if err := s.authorize(ctx, p, TransferPolicyCapability, transferPolicySubject, Protection{}); err != nil {
		return out, err
	}
	err = s.readTx(ctx, func(tx Transaction) error {
		out, err = s.readTransferPolicy(tx)
		return err
	})
	return
}

func (s *Service) ReplaceTransferPolicy(ctx context.Context, p Principal, key string, desired TransferPolicy) (out TransferPolicyStatus, err error) {
	guard := func(Transaction) error {
		return s.authorize(ctx, p, TransferPolicyCapability, transferPolicySubject, Protection{})
	}
	err = s.mutation(ctx, p, TransferPolicyCapability, transferPolicySubject, key, desired, guard, func(tx Transaction) (any, error) {
		if err := tx.Lock(transferPolicySubject); err != nil {
			return nil, err
		}
		current, err := s.readTransferPolicy(tx)
		if err != nil {
			return nil, err
		}
		limit := current.Limits
		if desired.Revision < 0 || desired.Revision >= (1<<53)-1 ||
			desired.AccountTransfers < 1 || desired.AccountTransfers > limit.AccountTransfers ||
			desired.AccountBytesPerSecond > limit.AccountBytesPerSecond ||
			desired.AccountBytesPerSecond < limit.MinimumBytesPerSecondPerSlot*int64(desired.AccountTransfers) {
			return nil, ErrInput
		}
		if desired.Revision != current.Policy.Revision {
			return nil, ErrConflict
		}
		desired.Revision++
		if err := tx.SaveTransferPolicy(desired); err != nil {
			return nil, err
		}
		return TransferPolicyStatus{Policy: desired, Limits: limit},
			s.emit(ctx, tx, p, "storage.transfer_policy.updated", transferPolicySubject, desired.Revision)
	}, &out)
	return
}

const accountTransferLease = 30 * time.Second

var errAccountTransferBusy = fmt.Errorf("account transfer budget occupied: %w", ErrCapacity)

type backgroundTransferKey struct{}

type accountTransfer struct {
	s  *Service
	id string
}

func (s *Service) accountTransfer(ctx context.Context, account string) (context.Context, transferPacer, func(), error) {
	if account == "" {
		return nil, nil, nil, ErrInput
	}
	lease := &accountTransfer{s: s, id: newID()}
	for {
		err := s.repo.Transaction(ctx, func(tx Transaction) error {
			// Serialize admission with policy writes across all processes.
			if err := tx.Lock(transferPolicySubject); err != nil {
				return err
			}
			current, err := s.readTransferPolicy(tx)
			if err != nil {
				return err
			}
			return tx.AdmitAccountTransfer(account, lease.id, current.Policy.AccountTransfers, current.Policy.AccountBytesPerSecond, accountTransferLease)
		})
		if err == nil {
			break
		}
		if !errors.Is(err, ErrCapacity) {
			return nil, nil, nil, err
		}
		// Background jobs yield the executor slot. An interactive request
		// waits within its existing deadline without issuing a provider call.
		if ctx.Value(backgroundTransferKey{}) == true {
			return nil, nil, nil, errAccountTransferBusy
		}
		if err := waitTransfer(ctx, 50*time.Millisecond); err != nil {
			return nil, nil, nil, err
		}
	}
	work, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(accountTransferLease / 3)
		defer ticker.Stop()
		for {
			select {
			case <-work.Done():
				return
			case <-ticker.C:
				refresh, stop := context.WithTimeout(work, 3*time.Second)
				err := s.repo.Transaction(refresh, func(tx Transaction) error {
					return tx.RenewAccountTransfer(lease.id, accountTransferLease)
				})
				stop()
				if err != nil {
					cancel(err)
					return
				}
			}
		}
	}()
	release := func() {
		cancel(nil)
		<-done
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		// A lost release is recovered by the database lease deadline.
		_ = s.repo.Transaction(cleanup, func(tx Transaction) error { return tx.ReleaseAccountTransfer(lease.id) })
	}
	return work, lease, release, nil
}

func (v *accountTransfer) wait(ctx context.Context, n int) error {
	var delay time.Duration
	if err := v.s.repo.Transaction(ctx, func(tx Transaction) error {
		var err error
		delay, err = tx.ReserveAccountBytes(v.id, n)
		return err
	}); err != nil {
		return err
	}
	return waitTransfer(ctx, delay)
}

func waitTransfer(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return context.Cause(ctx)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return context.Cause(ctx)
	}
}
