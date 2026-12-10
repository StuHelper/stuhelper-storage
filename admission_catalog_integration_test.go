package storage_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/httpapi"
	"github.com/StuHelper/stuhelper-storage/sdk"
)

type admissionPolicyV1 struct {
	Revision    int64                                     `json:"revision"`
	Rules       []storage.ContributionAdmissionRule       `json:"rules"`
	Memberships []storage.ContributionAdmissionMembership `json:"memberships"`
}

type namedAdmissionPolicy struct {
	admissionPolicyV1
	SubjectCatalog *sdk.ContributionAdmissionSubjectCatalog `json:"subject_catalog,omitempty"`
}

const admissionPolicyPath = "/api/v1/storage/contribution-admission-policy"
const namedAdmissionPolicyPath = admissionPolicyPath + "?include=subject_catalog"

func admissionCatalogRequest(h http.Handler, method, path, key string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer operator")
	if method == http.MethodPut {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
	}
	result := httptest.NewRecorder()
	h.ServeHTTP(result, request)
	return result
}

func jsonFixture(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func decodeAdmissionCatalogResult[T any](t *testing.T, reply *httptest.ResponseRecorder) T {
	t.Helper()
	var result T
	if reply.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", reply.Code, reply.Body.String())
	}
	decoder := json.NewDecoder(reply.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func subjectCatalog(roles, groups []sdk.ContributionAdmissionNamedSubject) *sdk.ContributionAdmissionSubjectCatalog {
	return &sdk.ContributionAdmissionSubjectCatalog{Roles: roles, Groups: groups}
}

func TestAdmissionSubjectCatalogPreservesLegacyPolicyAndReplay(t *testing.T) {
	h := harnessFor(t)
	handler, err := httpapi.New(h.s, headerPrincipalAuth{}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	owner := storage.ContributionOwnerDomain(h.actor)
	input := admissionPolicyV1{
		Rules: []storage.ContributionAdmissionRule{
			{SubjectKind: "role", SubjectID: "old-role", Levels: []string{"public"}},
			{SubjectKind: "group", SubjectID: "old-group", Levels: []string{"public"}},
		},
		Memberships: []storage.ContributionAdmissionMembership{
			{OwnerDomain: owner, RoleIDs: []string{"old-role", "unnamed-role"}, GroupIDs: []string{"old-group", "unnamed-group"}},
		},
	}
	oldBody := jsonFixture(t, input)
	original := input
	original.Revision = 1
	const oldKey = "pre-catalog-caller"
	oldOp := sha256.Sum256(jsonFixture(t, []string{h.actor.Issuer, h.actor.Subject, "storage.admissions.manage", "contribution-admission-policy", oldKey}))
	oldDigest := sha256.Sum256(oldBody)
	// A real policy and replay row written in exactly the pre-catalog shape.
	if err := h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
		if err := tx.SaveContributionAdmissionPolicy(storage.ContributionAdmissionPolicy{
			Revision: original.Revision, Rules: original.Rules, Memberships: original.Memberships,
		}); err != nil {
			return err
		}
		return tx.SaveIdempotency(storage.Idempotency{
			Key: hex.EncodeToString(oldOp[:]), Digest: hex.EncodeToString(oldDigest[:]),
			Result: jsonFixture(t, original), ExpiresAt: h.clock.Now().Add(time.Hour),
		})
	}); err != nil {
		t.Fatal(err)
	}

	initial := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodGet, namedAdmissionPolicyPath, "", nil))
	if initial.SubjectCatalog == nil || initial.SubjectCatalog.Roles == nil || initial.SubjectCatalog.Groups == nil ||
		len(initial.SubjectCatalog.Roles) != 0 || len(initial.SubjectCatalog.Groups) != 0 {
		t.Fatalf("legacy database should support opt-in with empty catalogs: %+v", initial.SubjectCatalog)
	}
	legacyRead := decodeAdmissionCatalogResult[admissionPolicyV1](t, admissionCatalogRequest(handler, http.MethodGet, admissionPolicyPath, "", nil))
	if !reflect.DeepEqual(legacyRead, original) {
		t.Fatalf("legacy fields changed: %+v", legacyRead)
	}

	update := namedAdmissionPolicy{
		admissionPolicyV1: original,
		SubjectCatalog: subjectCatalog(
			[]sdk.ContributionAdmissionNamedSubject{{Id: "old-role", Name: "  值班员  "}, {Id: "future-role", Name: "同名"}},
			[]sdk.ContributionAdmissionNamedSubject{{Id: "old-group", Name: "同名"}},
		),
	}
	modernBody := jsonFixture(t, update)
	saved := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, "new-client", modernBody))
	if saved.Revision != 2 || saved.SubjectCatalog == nil || len(saved.SubjectCatalog.Roles) != 2 || saved.SubjectCatalog.Roles[0].Name != "值班员" ||
		!reflect.DeepEqual(saved.Memberships, original.Memberships) || !reflect.DeepEqual(saved.Rules, original.Rules) {
		t.Fatalf("name update lost IDs or saved unexpected labels: %+v", saved)
	}

	// Opt-in is a projection independent of the original mutation fingerprint.
	oldReplay := decodeAdmissionCatalogResult[admissionPolicyV1](t, admissionCatalogRequest(handler, http.MethodPut, admissionPolicyPath, oldKey, oldBody))
	if !reflect.DeepEqual(oldReplay, original) {
		t.Fatalf("legacy replay returned a current snapshot: %+v", oldReplay)
	}
	extendedReplay := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, oldKey, oldBody))
	if !reflect.DeepEqual(extendedReplay, initial) {
		t.Fatalf("legacy receipt unexpectedly inherited names from a later revision: %+v", extendedReplay)
	}

	legacyUpdate := saved.admissionPolicyV1
	legacyUpdate.Memberships = slices.Clone(saved.Memberships)
	legacyUpdate.Memberships[0].RoleIDs = append(slices.Clone(saved.Memberships[0].RoleIDs), "future-role")
	legacySave := decodeAdmissionCatalogResult[admissionPolicyV1](t, admissionCatalogRequest(handler, http.MethodPut, admissionPolicyPath, "legacy-client", jsonFixture(t, legacyUpdate)))
	if legacySave.Revision != 3 || !reflect.DeepEqual(legacySave.Memberships, legacyUpdate.Memberships) {
		t.Fatalf("legacy write lost references: %+v", legacySave)
	}
	current := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodGet, namedAdmissionPolicyPath, "", nil))
	if !reflect.DeepEqual(current.SubjectCatalog, saved.SubjectCatalog) {
		t.Fatalf("legacy write removed names: %+v", current.SubjectCatalog)
	}
	current.SubjectCatalog = subjectCatalog([]sdk.ContributionAdmissionNamedSubject{}, []sdk.ContributionAdmissionNamedSubject{})
	cleared := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, "clear-names", jsonFixture(t, current)))
	if !reflect.DeepEqual(cleared.SubjectCatalog, current.SubjectCatalog) ||
		!reflect.DeepEqual(cleared.Rules, original.Rules) || !reflect.DeepEqual(cleared.Memberships, legacySave.Memberships) {
		t.Fatalf("clearing names changed legacy rule or member IDs: %+v", cleared)
	}

	modernReplay := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, "new-client", modernBody))
	if !reflect.DeepEqual(modernReplay, saved) {
		t.Fatalf("modern replay lost the names from its accepted revision: %+v", modernReplay)
	}
	modernLegacyProjection := decodeAdmissionCatalogResult[admissionPolicyV1](t, admissionCatalogRequest(handler, http.MethodPut, admissionPolicyPath, "new-client", modernBody))
	if !reflect.DeepEqual(modernLegacyProjection, saved.admissionPolicyV1) {
		t.Fatalf("modern replay failed legacy projection: %+v", modernLegacyProjection)
	}
	update.SubjectCatalog.Roles[0].Name = "不同名称"
	changed := admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, "new-client", jsonFixture(t, update))
	if changed.Code != http.StatusConflict {
		t.Fatalf("changed catalog reused a key: %d %s", changed.Code, changed.Body)
	}

	h.auth.denied.Store(true)
	for _, response := range []*httptest.ResponseRecorder{
		admissionCatalogRequest(handler, http.MethodGet, namedAdmissionPolicyPath, "", nil),
		admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, "new-client", modernBody),
	} {
		if response.Code != http.StatusForbidden {
			t.Fatalf("revoked operator saw subject catalog: %d %s", response.Code, response.Body)
		}
	}
}

func TestAdmissionSubjectCatalogValidationConcurrencyAndRollback(t *testing.T) {
	h := harnessFor(t)
	instance := registerContributor(t, h, "catalog-atomic-instance", h.actor, 4096)
	handler, err := httpapi.New(h.s, headerPrincipalAuth{}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`null`,
		`{"roles":[]}`,
		`{"roles":[{"id":"r","name":" " }],"groups":[]}`,
		`{"roles":[{"id":"r","name":"a"},{"id":"r","name":"b"}],"groups":[]}`,
		`{"roles":[{"id":"a","name":"共享组"},{"id":"b","name":" 共享组 "}],"groups":[]}`,
		`{"roles":[{"id":"a","name":"x\u0000y"}],"groups":[]}`,
		`{"roles":[{"id":"a","name":"` + strings.Repeat("界", 129) + `"}],"groups":[]}`,
	} {
		input := []byte(`{"revision":0,"rules":[],"memberships":[],"subject_catalog":` + body + "}")
		result := admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, "invalid", input)
		if result.Code != http.StatusBadRequest {
			t.Fatalf("invalid metadata status = %d: %s", result.Code, result.Body)
		}
	}
	if result := admissionCatalogRequest(handler, http.MethodGet, namedAdmissionPolicyPath+"&include=subject_catalog", "", nil); result.Code != http.StatusBadRequest {
		t.Fatalf("duplicate projection selector accepted: %d", result.Code)
	}

	base := admissionPolicyV1{Rules: []storage.ContributionAdmissionRule{}, Memberships: []storage.ContributionAdmissionMembership{}}
	outcomes := make(chan *httptest.ResponseRecorder, 2)
	for _, name := range []string{"值班一组", "值班二组"} {
		proposal := namedAdmissionPolicy{base, subjectCatalog([]sdk.ContributionAdmissionNamedSubject{}, []sdk.ContributionAdmissionNamedSubject{{Id: "existing", Name: name}})}
		body := jsonFixture(t, proposal)
		go func(key string) {
			outcomes <- admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, key, body)
		}(hex.EncodeToString([]byte(name)))
	}
	successes, conflicts := 0, 0
	for range 2 {
		switch result := <-outcomes; result.Code {
		case http.StatusOK:
			successes++
		case http.StatusConflict:
			conflicts++
		default:
			t.Fatalf("invalid concurrent outcome: %d %s", result.Code, result.Body)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("competing writes: %d succeeded and %d conflicted", successes, conflicts)
	}
	before := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodGet, namedAdmissionPolicyPath, "", nil))

	const rejectedEventConstraint = `ALTER TABLE storage.outbox_events ADD CONSTRAINT synthetic_catalog_rollback CHECK (payload->>'type' <> 'storage.contribution_admission.updated.v1') NOT VALID`
	if _, err := h.admin.Exec(rejectedEventConstraint); err != nil {
		t.Fatal(err)
	}
	proposed := namedAdmissionPolicy{
		admissionPolicyV1: admissionPolicyV1{
			Revision:    before.Revision,
			Rules:       []storage.ContributionAdmissionRule{{SubjectKind: "group", SubjectID: "existing", Levels: []string{}}},
			Memberships: []storage.ContributionAdmissionMembership{{OwnerDomain: instance.OwnerDomain, RoleIDs: []string{}, GroupIDs: []string{"existing"}}},
		},
		SubjectCatalog: subjectCatalog([]sdk.ContributionAdmissionNamedSubject{}, []sdk.ContributionAdmissionNamedSubject{{Id: "existing", Name: "应回滚"}}),
	}
	body := jsonFixture(t, proposed)
	result := admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, "failed-then-retried", body)
	if result.Code != http.StatusServiceUnavailable {
		t.Fatalf("store failure status = %d: %s", result.Code, result.Body)
	}
	after := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodGet, namedAdmissionPolicyPath, "", nil))
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("failed write modified policy or catalog: %+v", after)
	}
	if err := h.repo.Transaction(h.ctx, func(tx storage.Transaction) error {
		current, err := tx.InstanceSnapshot(instance.ID)
		if err == nil && !reflect.DeepEqual(current.ContributionLevels, instance.ContributionLevels) {
			t.Errorf("failed write changed effective instance admission: %+v", current.ContributionLevels)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`SELECT count(*) FROM storage.audit WHERE audit_action='storage.instance.admissions_changed.v1'`,
		`SELECT count(*) FROM storage.outbox_events WHERE payload->>'type'='storage.instance.admissions_changed.v1'`,
	} {
		var instances int
		if err := h.db.QueryRow(query).Scan(&instances); err != nil || instances != 0 {
			t.Fatalf("failed write left downstream changes, count=%d: %v", instances, err)
		}
	}
	if _, err := h.admin.Exec(`ALTER TABLE storage.outbox_events DROP CONSTRAINT synthetic_catalog_rollback`); err != nil {
		t.Fatal(err)
	}
	retried := decodeAdmissionCatalogResult[namedAdmissionPolicy](t, admissionCatalogRequest(handler, http.MethodPut, namedAdmissionPolicyPath, "failed-then-retried", body))
	if retried.Revision != before.Revision+1 || !reflect.DeepEqual(retried.SubjectCatalog, proposed.SubjectCatalog) {
		t.Fatalf("stored legacy conflict or failure became a replay: %+v", retried)
	}
}
