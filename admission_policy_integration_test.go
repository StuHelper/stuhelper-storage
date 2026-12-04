package storage_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/storagetest"
)

func registerContributor(t *testing.T, h *harness, id string, owner storage.Principal, limit int64) storage.Instance {
	t.Helper()
	until := h.clock.Now().Add(24 * time.Hour)
	i, err := h.s.Register(h.ctx, h.actor, "register-"+id, storage.Instance{ID: id, Adapter: "test", OwnerDomain: storage.ContributionOwnerDomain(owner),
		Ownership: "contributor", CredentialRef: id, CredentialRevision: 1, Root: "isolated", State: "paused", Authorized: true,
		ExpiresAt: until, Admissions: []storage.Admission{{Class: "public", Scope: "school-a", Plaintext: true, ExpiresAt: until}}})
	if err != nil {
		t.Fatal(err)
	}
	sn, err := h.s.ApplyContribution(h.ctx, h.actor, i.ID, storage.ContributionControl{ID: "contribution-" + id, OwnerDomain: i.OwnerDomain,
		ExpectedRevision: i.Revision, Revision: 1, State: "active", Until: until, LimitBytes: limit})
	if err != nil {
		t.Fatal(err)
	}
	i.Revision, i.State, i.Limit, i.ContributionControl = sn.Revision, sn.State, limit, sn.Control
	return i
}

func TestContributionTrustRequiresOwnerConsentAndAdministration(t *testing.T) {
	h := harnessFor(t)
	i := registerContributor(t, h, "contributed", h.actor, 1024)
	if _, err := h.s.CommandInstance(h.ctx, h.actor, i.ID, "premature", storage.InstanceCommand{Revision: i.Revision, Action: "trust"}); !errors.Is(err, storage.ErrDenied) {
		t.Fatal(err)
	}
	input := storage.TrustConsentRequest{Revision: i.Revision, Scope: "school-a", Classes: []string{"quarantine", "restricted"}, Until: i.ExpiresAt}
	other := storage.Principal{Issuer: "different-issuer", Subject: h.actor.Subject}
	if _, err := h.s.SetOwnTrustConsent(h.ctx, other, i.ID, "wrong-owner", input); !errors.Is(err, storage.ErrDenied) {
		t.Fatal(err)
	}
	c, err := h.s.SetOwnTrustConsent(h.ctx, h.actor, i.ID, "consent", input)
	if err != nil || c.Trusted || c.Consent == nil {
		t.Fatal(c, err)
	}
	state, err := h.s.CommandInstance(h.ctx, h.actor, i.ID, "trust", storage.InstanceCommand{Revision: c.Revision, Action: "trust"})
	if err != nil || !state.Trusted {
		t.Fatal(state, err)
	}
	existing, err := h.s.Instances(h.ctx, h.actor, 100, "")
	if err != nil || len(existing) != 1 {
		t.Fatal(err)
	}
	inst := existing[0]
	if !inst.CanWrite(storage.Protection{Class: "quarantine", Scope: "school-a"}, 1, h.clock.Now()) ||
		inst.CanWrite(storage.Protection{Class: "restricted", Scope: "school-b"}, 1, h.clock.Now()) ||
		inst.CanWrite(storage.Protection{Class: "unknown", Scope: "school-a"}, 1, h.clock.Now()) {
		t.Fatal("invalid trust scope")
	}
	input.Classes = []string{}
	input.Revision = state.Revision
	got, err := h.s.SetOwnTrustConsent(h.ctx, h.actor, i.ID, "withdraw", input)
	if err != nil || got.Trusted || got.Consent != nil {
		t.Fatal(got, err)
	}
	var decisions int
	if err := h.db.QueryRow(`SELECT count(*) FROM storage.audit WHERE data ? 'trust_decision'`).Scan(&decisions); err != nil || decisions != 2 {
		t.Fatal(decisions, err)
	}
}

func TestAdmissionReservesThresholdAndPrefersContributions(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3} {
		t.Run(string(rune('0'+n)), func(t *testing.T) {
			h := harnessFor(t)
			p := storage.Protection{Class: "public", Scope: "school-a", Public: true}
			body := []byte("scoped upload")
			digest := sha256.Sum256(body)
			q := storage.CreateRequest{ClientKey: "one", Deduplicate: true, Size: int64(len(body)), SHA256: hex.EncodeToString(digest[:]), Protection: p, ReserveFor: &p}
			if _, err := h.s.Create(h.ctx, h.actor, "empty", q); !errors.Is(err, storage.ErrCapacity) {
				t.Fatal(err)
			}
			var objects int
			if err := h.db.QueryRow("SELECT count(*) FROM storage.objects").Scan(&objects); err != nil || objects != 0 {
				t.Fatal(objects, err)
			}
			for j := 0; j < n; j++ {
				registerContributor(t, h, string(rune('a'+j)), h.actor, int64(len(body)))
			}
			cfg := storage.FallbackConfig{ID: "fallback", AccountDomain: "cos:fixture", Root: "replicas", Scopes: []string{"school-a"}, AlertPercent: 80, Limit: int64(len(body))}
			if err := h.s.ConfigureFallback(h.ctx, h.actor, cfg); err != nil {
				t.Fatal(err)
			}
			state, err := h.s.Create(h.ctx, h.actor, "create", q)
			if err != nil {
				t.Fatal(err)
			}
			inst, err := h.s.Instances(h.ctx, h.actor, 100, "")
			if err != nil {
				t.Fatal(err)
			}
			var held int64
			for _, i := range inst {
				held += i.Reserved
				if i.IsFallback() && (i.Reserved > 0) != (n < 2) {
					t.Fatal("unexpected fallback reservation", n, i.Reserved)
				}
			}
			if held != int64(len(body))*int64(min(n+1, 2)) {
				t.Fatal("incorrect reservation", held)
			}
			if _, err := h.s.Ingest(h.ctx, h.actor, state.ID, "ingest", bytes.NewReader(body)); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				h.run(t)
			}
			got, err := h.s.Status(h.ctx, h.actor, state.ID)
			if err != nil || !got.CanReference() || got.VerifiedCOSOnly != (n == 0) || got.Healthy != min(n+1, 2) {
				t.Fatal(got, err)
			}
			if _, err = h.s.Reference(h.ctx, h.actor, state.ID, "attach", storage.Reference{Module: "media", ID: "ok"}, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAdmissionPlansBothProtectionStagesTogether(t *testing.T) {
	for _, tc := range []struct {
		name             string
		quarantineOnly   []string
		budgetPerAccount int64
		cosBudget        int64
		mode             string
		quarantine       []string
		public           []string
	}{
		{name: "reserve_dual_eligible_accounts_for_publication", quarantineOnly: []string{"c", "d"}, budgetPerAccount: 1, mode: "bhpan", quarantine: []string{"c", "d"}, public: []string{"a", "b"}},
		{name: "overlapping_capacity_exhausted", quarantineOnly: []string{"c"}, budgetPerAccount: 1, mode: "paused"},
		{name: "account_has_space_for_both", budgetPerAccount: 2, mode: "bhpan", quarantine: []string{"a", "b"}, public: []string{"a", "b"}},
		{name: "both_stages_reach_threshold_with_cos", budgetPerAccount: 1, cosBudget: 2, mode: "mixed", quarantine: []string{"a", "cos"}, public: []string{"b", "cos"}},
		{name: "only_one_stage_can_use_cos", budgetPerAccount: 1, cosBudget: 1, mode: "cos_only", quarantine: []string{"a", "b"}, public: []string{"cos"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := harnessFor(t)
			data := []byte("two-stage upload")
			size := int64(len(data))
			owner := storage.ContributionOwnerDomain(h.actor)
			policy := storage.ContributionAdmissionPolicy{
				Rules:       []storage.ContributionAdmissionRule{},
				Memberships: []storage.ContributionAdmissionMembership{},
			}
			for _, id := range append([]string{"a", "b"}, tc.quarantineOnly...) {
				i := registerContributor(t, h, id, h.actor, tc.budgetPerAccount*size)
				if _, err := storagetest.Trust(h.ctx, h.s, h.actor, i, "school-a", []string{"quarantine"}); err != nil {
					t.Fatal(err)
				}
				if slices.Contains(tc.quarantineOnly, id) {
					policy.Rules = append(policy.Rules, storage.ContributionAdmissionRule{
						SubjectKind: "contributor", SubjectID: owner, InstanceID: id, Levels: []string{"quarantine"},
					})
				}
			}
			if _, err := h.s.ReplaceContributionAdmissionPolicy(h.ctx, h.actor, "quarantine-only", policy); err != nil {
				t.Fatal(err)
			}
			if tc.cosBudget > 0 {
				cfg := storage.FallbackConfig{ID: "cos", AccountDomain: "cos:fixture", Root: "replicas", Scopes: []string{"school-a"}, AlertPercent: 80, Limit: tc.cosBudget * size}
				if err := h.s.ConfigureFallback(h.ctx, h.actor, cfg); err != nil {
					t.Fatal(err)
				}
			}
			quarantine := storage.Protection{Class: "quarantine", Scope: "school-a"}
			public := storage.Protection{Class: "public", Scope: "school-a", Public: true}
			digest := sha256.Sum256(data)
			placement, err := h.s.CheckPlacement(h.ctx, h.actor, []storage.Protection{quarantine, public}, size)
			if err != nil {
				t.Fatal(err)
			}
			req := storage.CreateRequest{ClientKey: "upload", Deduplicate: true, Size: size, SHA256: hex.EncodeToString(digest[:]), Protection: quarantine, ReserveFor: &public}
			created, err := h.s.Create(h.ctx, h.actor, "upload", req)
			if tc.mode == "paused" {
				if placement.Mode != "paused" || placement.Reason != storage.ErrReplicaSpace.Error() || !errors.Is(err, storage.ErrReplicaSpace) {
					t.Fatalf("two stages exceeded shared capacity: preflight=%+v create=%v", placement, err)
				}
				var objects, groups int
				if err := h.db.QueryRow("SELECT (SELECT count(*) FROM storage.objects), (SELECT count(*) FROM storage.content_groups)").Scan(&objects, &groups); err != nil || objects != 0 || groups != 0 {
					t.Fatalf("failed create left %d objects and %d groups: %v", objects, groups, err)
				}
				instances, err := h.s.Instances(h.ctx, h.actor, 100, "")
				if err != nil {
					t.Fatal(err)
				}
				for _, i := range instances {
					if i.Reserved != 0 {
						t.Fatalf("failed create left bytes reserved on %s: %d", i.ID, i.Reserved)
					}
				}
				return
			}
			if placement.Mode != tc.mode || err != nil {
				t.Fatalf("valid joint plan refused: preflight=%+v create=%v", placement, err)
			}
			replayed, err := h.s.Create(h.ctx, h.actor, "upload", req)
			if err != nil || replayed.ID != created.ID {
				t.Fatalf("idempotent create changed receipt: %q then %q, %v", created.ID, replayed.ID, err)
			}
			rows, err := h.db.Query(`SELECT o.data->'protection'->>'class', r.instance_id, r.data->>'state', (r.data->>'size')::bigint
FROM storage.replicas r JOIN storage.objects o ON o.id = r.object_id ORDER BY r.instance_id`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			got := map[string][]string{}
			for rows.Next() {
				var class, instance, state string
				var reserved int64
				if err := rows.Scan(&class, &instance, &state, &reserved); err != nil {
					t.Fatal(err)
				}
				if state != "held" || reserved != size {
					t.Fatalf("unexpected reservation on %s: state=%s size=%d", instance, state, reserved)
				}
				got[class] = append(got[class], instance)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got["public"], tc.public) || !slices.Equal(got["quarantine"], tc.quarantine) {
				t.Fatalf("wrong instances reserved for each stage: %v", got)
			}
			wantReserved := map[string]int64{}
			for _, id := range append(slices.Clone(tc.public), tc.quarantine...) {
				wantReserved[id] += size
			}
			instances, err := h.s.Instances(h.ctx, h.actor, 100, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, inst := range instances {
				if inst.Reserved != wantReserved[inst.ID] {
					t.Fatalf("wrong reservation on %s: %d, want %d", inst.ID, inst.Reserved, wantReserved[inst.ID])
				}
			}
		})
	}
}

func TestContributionAdmissionNarrowingRepairsVerifiedReplicas(t *testing.T) {
	h := harnessFor(t)
	owner := storage.ContributionOwnerDomain(h.actor)
	for _, id := range []string{"a", "b", "c"} {
		i := registerContributor(t, h, id, h.actor, 1<<20)
		if _, err := storagetest.Trust(h.ctx, h.s, h.actor, i, "school-a", []string{"quarantine"}); err != nil {
			t.Fatal(err)
		}
	}
	data := []byte("quarantined example")
	sum := sha256.Sum256(data)
	object, err := h.s.Create(h.ctx, h.actor, "quarantine", storage.CreateRequest{
		Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), Protection: storage.Protection{Class: "quarantine", Scope: "school-a"},
		Policy: storage.Policy{Target: 2, Publish: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.ingest(t, object.ID, data)
	h.reconcile(t)
	h.run(t)
	before, err := h.s.Status(h.ctx, h.actor, object.ID)
	if err != nil || before.Healthy != 2 || len(h.provider.files["a"]) != 1 || len(h.provider.files["b"]) != 1 {
		t.Fatalf("expected two verified contribution replicas: %+v %v", before, err)
	}
	policy := storage.ContributionAdmissionPolicy{
		Rules:       []storage.ContributionAdmissionRule{{SubjectKind: "contributor", SubjectID: owner, InstanceID: "a", Levels: []string{"public"}}},
		Memberships: []storage.ContributionAdmissionMembership{},
	}
	for attempt := 0; attempt < 2; attempt++ {
		applied, err := h.s.ReplaceContributionAdmissionPolicy(h.ctx, h.actor, "narrow", policy)
		if err != nil || applied.Revision != 1 {
			t.Fatal(applied, err)
		}
	}
	after, err := h.s.Status(h.ctx, h.actor, object.ID)
	if err != nil || after.Healthy != 1 || after.CanReference() {
		t.Fatalf("withdrawn contribution still counted: %+v %v", after, err)
	}
	h.reconcile(t)
	h.run(t)
	h.reconcile(t)
	h.run(t)
	repaired, err := h.s.Status(h.ctx, h.actor, object.ID)
	if err != nil || repaired.Healthy != 2 || len(h.provider.files["a"]) != 0 || len(h.provider.files["b"]) != 1 || len(h.provider.files["c"]) != 1 {
		t.Fatalf("replacement or cleanup failed: %+v %v", repaired, err)
	}
	var audits int
	if err := h.db.QueryRow(`SELECT count(*) FROM storage.audit WHERE audit_action='storage.contribution_admission.updated.v1'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("expected one policy audit after retry, got %d: %v", audits, err)
	}
}
