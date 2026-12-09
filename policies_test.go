package storage_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/StuHelper/stuhelper-platform/policy"
	storage "github.com/StuHelper/stuhelper-storage"
)

type stubStoragePolicyRepo struct {
	policy.Repository
	values map[policy.Target]json.RawMessage
	err    error
}

func (r *stubStoragePolicyRepo) Effective(_ context.Context, target policy.Target) (policy.Persisted, error) {
	if r.err != nil {
		return policy.Persisted{}, r.err
	}
	if v, ok := r.values[target]; ok {
		return policy.Persisted{Target: target, Revision: policy.Revision{Revision: 1, Value: v}}, nil
	}
	return policy.Persisted{}, policy.ErrNotFound
}

func newStoragePolicyStore(t *testing.T, repo *stubStoragePolicyRepo) *policy.Store {
	t.Helper()
	reg := policy.NewPlatformRegistry()
	for _, desc := range storage.PolicyDescriptors() {
		if err := reg.Register(desc); err != nil {
			t.Fatalf("register descriptor %s: %v", desc.Key, err)
		}
	}
	return policy.NewStore(reg, repo, time.Minute)
}

func TestStoragePolicyDescriptorsValidation(t *testing.T) {
	repo := &stubStoragePolicyRepo{values: map[policy.Target]json.RawMessage{}}
	store := newStoragePolicyStore(t, repo)
	ctx := context.Background()

	for _, bad := range []string{`1`, `6`, `0`} {
		if _, err := store.Update(ctx, policy.Change{
			Target:         policy.Target{Key: storage.PolicyTargetReplicas},
			Actor:          "admin",
			IdempotencyKey: "bad-target-" + bad,
			Reason:         "range check",
		}, json.RawMessage(bad)); !errors.Is(err, policy.ErrInvalid) {
			t.Fatalf("expected policy.ErrInvalid for target_replicas=%s, got %v", bad, err)
		}
	}
	if _, err := store.Update(ctx, policy.Change{
		Target:         policy.Target{Key: storage.PolicyInstanceSafetyMarginBytes},
		Actor:          "admin",
		IdempotencyKey: "bad-margin-neg",
		Reason:         "negative margin",
	}, json.RawMessage(`-1`)); !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("expected policy.ErrInvalid for negative safety margin, got %v", err)
	}
}

func TestDynamicTargetReplicasAndSafetyMarginFloor(t *testing.T) {
	repo := &stubStoragePolicyRepo{values: map[policy.Target]json.RawMessage{}}
	store := newStoragePolicyStore(t, repo)
	h := harnessFor(t, func(cfg *storage.Config) {
		cfg.Policies = store
	})

	// 1. Update storage.target_replicas to 4 and verify new objects/contents adopt Target=4, Publish=2.
	repo.values[policy.Target{Key: storage.PolicyTargetReplicas}] = json.RawMessage(`4`)
	store.Invalidate(storage.PolicyTargetReplicas)

	sum := sha256.Sum256([]byte("policy-driven-object"))
	digest := hex.EncodeToString(sum[:])
	prot := storage.Protection{Class: "public", Scope: "school-a", Public: true}
	created, err := h.s.Create(h.ctx, h.actor, "create-target-4", storage.CreateRequest{
		Size:       int64(len("policy-driven-object")),
		SHA256:     digest,
		Protection: prot,
	})
	if err != nil {
		t.Fatalf("create object: %v", err)
	}
	if created.Policy != (storage.Policy{Target: 4, Publish: 2}) {
		t.Fatalf("expected Policy{Target:4, Publish:2}, got %+v", created.Policy)
	}
	contentObj, err := h.s.Create(h.ctx, h.actor, "create-content-target-4", storage.CreateRequest{
		Deduplicate: true,
		Size:        int64(len("policy-driven-object")),
		SHA256:      digest,
		Protection:  prot,
	})
	if err != nil {
		t.Fatalf("create deduplicated content: %v", err)
	}
	if contentObj.Policy != (storage.Policy{Target: 4, Publish: 2}) {
		t.Fatalf("expected deduplicated Policy{Target:4, Publish:2}, got %+v", contentObj.Policy)
	}

	// Changing default target_replicas must NOT break idempotent or ClientKey retries with omitted Policy.
	repo.values[policy.Target{Key: storage.PolicyTargetReplicas}] = json.RawMessage(`5`)
	store.Invalidate(storage.PolicyTargetReplicas)
	retryObj, err := h.s.Create(h.ctx, h.actor, "create-target-4", storage.CreateRequest{
		Size:       int64(len("policy-driven-object")),
		SHA256:     digest,
		Protection: prot,
	})
	if err != nil || retryObj.ID != created.ID || retryObj.Policy != (storage.Policy{Target: 4, Publish: 2}) {
		t.Fatalf("idempotent object retry after target_replicas change failed: st=%+v err=%v", retryObj, err)
	}
	retryContent, err := h.s.Create(h.ctx, h.actor, "create-content-target-4", storage.CreateRequest{
		Deduplicate: true,
		Size:        int64(len("policy-driven-object")),
		SHA256:      digest,
		Protection:  prot,
	})
	if err != nil || retryContent.ID != contentObj.ID || retryContent.Policy != (storage.Policy{Target: 4, Publish: 2}) {
		t.Fatalf("idempotent content retry after target_replicas change failed: st=%+v err=%v", retryContent, err)
	}

	// 2. Register an instance with SafetyMargin=5, then dynamically raise and lower global floor.
	owner := storage.Principal{Issuer: "test", Subject: "owner-margin"}
	h.provider.verificationClock = h.clock.Now
	h.provider.quota = &storage.ProviderQuotaSample{TotalBytes: 200, UsedBytes: 30}
	until := h.clock.Now().Add(time.Hour)
	inst, err := h.s.Register(h.ctx, h.actor, "margin-disk", storage.Instance{
		ID: "margin-disk", Adapter: "test", OwnerDomain: storage.ContributionOwnerDomain(owner),
		Ownership: "contributor", CredentialRef: "margin-disk", CredentialRevision: 1, Root: "isolated",
		State: "paused", Authorized: true, SafetyMargin: 5, ExpiresAt: until,
		Admissions: []storage.Admission{{Class: "public", Scope: "school-a", Plaintext: true, ExpiresAt: until}},
	})
	if err != nil {
		t.Fatalf("register instance: %v", err)
	}

	repo.values[policy.Target{Key: storage.PolicyInstanceSafetyMarginBytes}] = json.RawMessage(`50`)
	store.Invalidate(storage.PolicyInstanceSafetyMarginBytes)

	caps, err := h.s.InspectOwnerCapacities(h.ctx, h.actor, owner, []string{inst.ID})
	if err != nil {
		t.Fatalf("inspect capacities with floor 50: %v", err)
	}
	if got := caps[inst.ID]; got.SafetyMarginBytes != 50 || got.MaxContributableBytes == nil || *got.MaxContributableBytes != 120 {
		t.Fatalf("expected effective margin 50 and max 120, got %+v", got)
	}
	if _, err := h.s.ApplyContribution(h.ctx, h.actor, inst.ID, storage.ContributionControl{
		ID: "grant-margin", OwnerDomain: inst.OwnerDomain, Revision: 1, ExpectedRevision: inst.Revision,
		State: "active", LimitBytes: 121, PersonalReserve: 0, Until: until,
	}); !errors.Is(err, storage.ErrContributionLimitExceeded) {
		t.Fatalf("expected ErrContributionLimitExceeded above floor-adjusted max, got %v", err)
	}

	// Lower global floor back to 0 and verify instance's own SafetyMargin=5 is restored cleanly.
	repo.values[policy.Target{Key: storage.PolicyInstanceSafetyMarginBytes}] = json.RawMessage(`0`)
	store.Invalidate(storage.PolicyInstanceSafetyMarginBytes)

	caps, err = h.s.InspectOwnerCapacities(h.ctx, h.actor, owner, []string{inst.ID})
	if err != nil {
		t.Fatalf("inspect capacities after lowering floor: %v", err)
	}
	if got := caps[inst.ID]; got.SafetyMarginBytes != 5 || got.MaxContributableBytes == nil || *got.MaxContributableBytes != 165 {
		t.Fatalf("expected restored per-instance margin 5 and max 165, got %+v", got)
	}
}

func TestStoragePolicyOutageFailsClosed(t *testing.T) {
	repo := &stubStoragePolicyRepo{err: errors.New("policy db down")}
	store := newStoragePolicyStore(t, repo)
	h := harnessFor(t, func(cfg *storage.Config) {
		cfg.Policies = store
	})
	sum := sha256.Sum256([]byte("outage-object"))
	_, err := h.s.Create(h.ctx, h.actor, "outage-create", storage.CreateRequest{
		Size:       int64(len("outage-object")),
		SHA256:     hex.EncodeToString(sum[:]),
		Protection: storage.Protection{Class: "public", Scope: "school-a", Public: true},
	})
	if !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable on policy store outage, got %v", err)
	}
}
