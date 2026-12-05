package custody

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
)

const (
	minTermSeconds = 3600
	maxTermSeconds = 366 * 86400

	termPolicyAction  = "storage.custody.operations.policy.manage"
	termPolicySubject = "term-policy"
	maxTermRevision   = 1<<53 - 1
)

var policyRequestKey = regexp.MustCompile(`^[!-~]{1,128}$`)

type TermPolicyRevision struct {
	Revision       int64 `json:"revision"`
	MaxTermSeconds int64 `json:"max_term_seconds"`
}

type TermPolicy struct {
	TermPolicyRevision
	HardMaxTermSeconds int64 `json:"hard_max_term_seconds"`
}

type TermPolicyUpdate struct {
	ExpectedRevision int64 `json:"expected_revision"`
	MaxTermSeconds   int64 `json:"max_term_seconds"`
}

// BootstrapPolicy records the deployment default on first start. Subsequent
// starts keep the published revision and apply the local hard ceiling on reads.
func (s *Service) BootstrapPolicy(ctx context.Context) error {
	return s.repo.Transaction(ctx, func(tx Tx) error {
		_, err := s.readTermPolicy(tx)
		return err
	})
}

func (s *Service) readTermPolicy(tx Tx) (TermPolicy, error) {
	stored, err := tx.TermPolicy()
	ceiling := s.cfg.Policy.MaxTermSeconds
	if errors.Is(err, storage.ErrNotFound) {
		// Initialize the same revision for library consumers that assemble
		// custody without a separate bootstrap step.
		stored = TermPolicyRevision{MaxTermSeconds: ceiling}
		err = tx.AppendTermPolicy(stored)
	}
	if err != nil {
		return TermPolicy{}, err
	}
	stored.MaxTermSeconds = min(stored.MaxTermSeconds, ceiling)
	return TermPolicy{TermPolicyRevision: stored, HardMaxTermSeconds: ceiling}, nil
}

func (s *Service) EffectivePolicy(ctx context.Context) (Policy, error) {
	out := s.Policy()
	err := s.repo.Transaction(ctx, func(tx Tx) error {
		term, err := s.readTermPolicy(tx)
		if err == nil {
			out.MaxTermSeconds = term.MaxTermSeconds
		}
		return err
	})
	if err != nil {
		return Policy{}, err
	}
	return out, nil
}

func (s *Service) TermPolicy(ctx context.Context, actor storage.Principal) (TermPolicy, error) {
	var out TermPolicy
	if err := s.authorize(ctx, actor, termPolicyAction, ""); err != nil {
		return out, err
	}
	err := s.repo.Transaction(ctx, func(tx Tx) error {
		if err := s.authorize(ctx, actor, termPolicyAction, ""); err != nil {
			return err
		}
		var err error
		out, err = s.readTermPolicy(tx)
		return err
	})
	return out, err
}

func (s *Service) SetTermPolicy(ctx context.Context, actor storage.Principal, key string, update TermPolicyUpdate) (TermPolicy, error) {
	var out TermPolicy
	if err := s.authorize(ctx, actor, termPolicyAction, ""); err != nil {
		return out, err
	}
	if !policyRequestKey.MatchString(key) || update.ExpectedRevision < 0 || update.ExpectedRevision >= maxTermRevision ||
		update.MaxTermSeconds < minTermSeconds || update.MaxTermSeconds > maxTermSeconds {
		return out, storage.ErrInput
	}
	scope, _ := json.Marshal([]string{termPolicyAction, actor.Issuer, actor.Subject, key})
	keyHash := sha256.Sum256(scope)
	receiptKey := hex.EncodeToString(keyHash[:])
	raw, _ := json.Marshal(update)
	inputHash := sha256.Sum256(raw)
	inputDigest := hex.EncodeToString(inputHash[:])
	err := s.repo.Transaction(ctx, func(tx Tx) error {
		if err := s.authorize(ctx, actor, termPolicyAction, ""); err != nil {
			return err
		}
		now := s.cfg.Clock()
		old, err := tx.Idempotency(receiptKey)
		if err == nil && old.ExpiresAt.After(now) {
			if old.Digest != inputDigest {
				return storage.ErrConflict
			}
			if json.Unmarshal(old.Result, &out) != nil {
				return storage.ErrUnavailable
			}
			return nil
		}
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return err
		}
		ceiling := s.cfg.Policy.MaxTermSeconds
		if update.MaxTermSeconds > ceiling {
			return storage.ErrInput
		}
		current, err := s.readTermPolicy(tx)
		if err != nil {
			return err
		}
		if current.Revision != update.ExpectedRevision {
			return storage.ErrConflict
		}
		revision := TermPolicyRevision{Revision: current.Revision + 1, MaxTermSeconds: update.MaxTermSeconds}
		if err = tx.AppendTermPolicy(revision); err != nil {
			return err
		}
		out = TermPolicy{TermPolicyRevision: revision, HardMaxTermSeconds: ceiling}
		result, err := json.Marshal(out)
		if err != nil {
			return storage.ErrUnavailable
		}
		if err = tx.SaveIdempotency(storage.Idempotency{
			Key: receiptKey, Digest: inputDigest, ObjectID: termPolicySubject, Result: result, ExpiresAt: now.Add(24 * time.Hour),
		}); err != nil {
			return err
		}
		return s.emit(ctx, tx, actor, termPolicySubject, revision.Revision, "term_policy_updated", "success")
	})
	if err != nil {
		return TermPolicy{}, err
	}
	return out, nil
}
