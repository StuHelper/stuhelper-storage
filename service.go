package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/StuHelper/stuhelper-platform/policy"
)

type Config struct {
	RestrictedWrites          bool
	RestrictedIntakeControl   func() bool
	ContentKeys               *ContentKeyring
	IntakeScopes              []string
	Clock                     func() time.Time
	MaxObjectSize             int64
	TemporaryDirectory        string
	ParallelTransfers         int
	Lease                     time.Duration
	VerificationAge           time.Duration
	QuotaValidity             time.Duration
	OutboxRetention           time.Duration
	JobRetention              time.Duration
	CustodyOperationRetention time.Duration
	MaxAttempts               int
	TemporaryBytes            int64
	MaxOutstandingJobs        int
	AccountTransfers          int
	BytesPerSecond            int64
	AccountBytesPerSecond     int64
	Observer                  Observer
	Policies                  *policy.Store
}
type Service struct {
	repo         Repository
	auth         Authorizer
	resolver     Resolver
	accountHints AccountHintSource
	quotaRetries sync.Map
	verifier     Verifier
	cfg          Config
	now          func() time.Time
	slots        chan struct{}
	staging      *staging
	lifecycle    sync.Mutex
	stopping     bool
	active       int
	stopCtx      context.Context
	cancel       context.CancelFunc
	closed       chan struct{}
	closeErr     error
	bandwidth    *pacer
}

type BudgetSummary struct {
	MaxObjectSize         int64
	Lease                 time.Duration
	QuotaValidity         time.Duration
	VerificationAge       time.Duration
	ParallelTransfers     int
	BytesPerSecond        int64
	AccountBytesPerSecond int64
}

func (s *Service) BudgetSummary() BudgetSummary {
	return BudgetSummary{
		MaxObjectSize:         s.cfg.MaxObjectSize,
		Lease:                 s.cfg.Lease,
		QuotaValidity:         s.cfg.QuotaValidity,
		VerificationAge:       s.cfg.VerificationAge,
		ParallelTransfers:     s.cfg.ParallelTransfers,
		BytesPerSecond:        s.cfg.BytesPerSecond,
		AccountBytesPerSecond: s.cfg.AccountBytesPerSecond,
	}
}

func minTransferLease(maxObjectSize, effectiveRate int64) time.Duration {
	totalBytes := uint64(maxObjectSize) * 2
	rate := uint64(effectiveRate)
	wholeSeconds := totalBytes / rate
	remBytes := totalBytes % rate
	const maxLeaseSeconds = uint64(30*60 + 1)
	if wholeSeconds > maxLeaseSeconds {
		return 31 * time.Minute
	}
	nanos := wholeSeconds*uint64(time.Second) + (remBytes*uint64(time.Second)+rate-1)/rate
	return time.Duration(nanos)
}

func New(repo Repository, auth Authorizer, resolver Resolver, verifier Verifier, cfg Config) (*Service, error) {
	if cfg.RestrictedWrites && cfg.ContentKeys == nil {
		return nil, ErrRestrictedUnavailable
	}
	if cfg.QuotaValidity == 0 {
		cfg.QuotaValidity = 5 * time.Minute
	}
	if cfg.QuotaValidity < time.Minute || cfg.QuotaValidity > 24*time.Hour {
		return nil, ErrInput
	}
	if cfg.OutboxRetention == 0 {
		cfg.OutboxRetention = 90 * 24 * time.Hour
	}
	if cfg.JobRetention == 0 {
		cfg.JobRetention = 7 * 24 * time.Hour
	}
	if cfg.CustodyOperationRetention == 0 {
		cfg.CustodyOperationRetention = 30 * 24 * time.Hour
	}
	if cfg.OutboxRetention < time.Hour || cfg.JobRetention < time.Hour || cfg.CustodyOperationRetention < 24*time.Hour {
		return nil, ErrInput
	}
	if repo == nil || auth == nil || resolver == nil || verifier == nil || cfg.MaxObjectSize < 1 || cfg.MaxObjectSize > 1<<30 || cfg.TemporaryDirectory == "" || cfg.ParallelTransfers < 1 || cfg.ParallelTransfers > 16 || cfg.Lease < time.Minute || cfg.Lease > 30*time.Minute || cfg.VerificationAge < time.Minute || cfg.MaxAttempts < 1 || cfg.MaxAttempts > 100 {
		return nil, ErrInput
	}
	if cfg.TemporaryBytes == 0 {
		cfg.TemporaryBytes = 2 * (cfg.MaxObjectSize + 1) * int64(cfg.ParallelTransfers)
	}
	if cfg.MaxOutstandingJobs == 0 {
		cfg.MaxOutstandingJobs = 10000
	}
	if cfg.AccountTransfers == 0 {
		cfg.AccountTransfers = 1
	}
	if cfg.BytesPerSecond == 0 {
		cfg.BytesPerSecond = 64 << 20
	}
	if cfg.AccountBytesPerSecond == 0 {
		cfg.AccountBytesPerSecond = 16 << 20
	}
	if cfg.TemporaryBytes < 2*(cfg.MaxObjectSize+1) || cfg.MaxOutstandingJobs < 1 || cfg.MaxOutstandingJobs > 100000 || cfg.AccountTransfers < 1 || cfg.AccountTransfers > cfg.ParallelTransfers || cfg.BytesPerSecond < 1 || cfg.AccountBytesPerSecond < 1 {
		return nil, ErrInput
	}
	effectiveRate := min(cfg.BytesPerSecond, cfg.AccountBytesPerSecond)
	if requiredLease := minTransferLease(cfg.MaxObjectSize, effectiveRate); cfg.Lease < requiredLease {
		return nil, fmt.Errorf("%w: lease %s is shorter than minimum transfer duration %s", ErrInput, cfg.Lease, requiredLease)
	}
	staging, err := openStaging(cfg.TemporaryDirectory, cfg.TemporaryBytes)
	if err != nil {
		return nil, err
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	stopCtx, cancel := context.WithCancel(context.Background())
	bandwidth := newPacer(cfg.BytesPerSecond)
	accountHints, _ := resolver.(AccountHintSource)
	service := &Service{repo: repo, auth: auth, accountHints: accountHints, verifier: verifier, cfg: cfg, now: clock, slots: make(chan struct{}, cfg.ParallelTransfers), staging: staging, stopCtx: stopCtx, cancel: cancel, closed: make(chan struct{}), bandwidth: bandwidth}
	service.resolver = &limitedResolver{inner: resolver, global: bandwidth, admit: service.accountTransfer}
	return service, nil
}
func (s *Service) authorize(ctx context.Context, p Principal, action, id string, protection Protection) error {
	if s.stopCtx.Err() != nil {
		return ErrUnavailable
	}
	if !p.Valid() {
		return ErrDenied
	}
	return s.auth.Authorize(ctx, p, action, id, protection)
}
func requestHash(value any) string {
	b, _ := json.Marshal(value)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func validKey(key string) bool {
	if len(key) < 1 || len(key) > 128 {
		return false
	}
	for _, c := range []byte(key) {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}

func (s *Service) checkIdempotency(ctx context.Context, p Principal, action, id, key string, request any, guard func(Transaction) error, out any) (bool, error) {
	if !validKey(key) || !p.Valid() {
		return false, ErrInput
	}
	operation := requestHash([]string{p.Issuer, p.Subject, action, id, key})
	hash := requestHash(request)
	hit := false
	err := s.repo.Transaction(ctx, func(tx Transaction) error {
		if err := tx.Lock("operation:" + operation); err != nil {
			return err
		}
		if err := guard(tx); err != nil {
			return err
		}
		previous, err := tx.Idempotency(operation)
		if errors.Is(err, ErrNotFound) || (err == nil && !previous.ExpiresAt.After(s.now())) {
			return nil
		}
		if err != nil {
			return err
		}
		if previous.Digest != hash {
			return ErrConflict
		}
		if json.Unmarshal(previous.Result, out) != nil {
			return ErrUnavailable
		}
		hit = true
		return nil
	})
	return hit, err
}

const createDigestVersionPrefix = "v2:"

func createRequestHash(r CreateRequest) string {
	return createDigestVersionPrefix + requestHash(r)
}

func legacyCreateDigest(rawReq CreateRequest) string {
	legacy := rawReq
	if legacy.Policy == (Policy{}) {
		legacy.Policy = Policy{Target: int(defaultTargetReplicas), Publish: 2}
	}
	return requestHash(legacy)
}

func matchesCreateDigest(saved string, rawReq CreateRequest) bool {
	if saved == createRequestHash(rawReq) {
		return true
	}
	if strings.HasPrefix(saved, createDigestVersionPrefix) {
		return false
	}
	return saved == legacyCreateDigest(rawReq)
}

// mutation persists the exact replay response with its audit/outbox effects.
// Current authorization is checked even when returning an earlier response.
func (s *Service) mutation(ctx context.Context, p Principal, action, id, key string, request any, guard func(Transaction) error, apply func(Transaction) (any, error), out any) error {
	return s.mutationWithDigest(ctx, p, action, id, key, requestHash(request), "", guard, apply, out)
}

func (s *Service) mutationWithDigest(ctx context.Context, p Principal, action, id, key, hash, legacyDigest string, guard func(Transaction) error, apply func(Transaction) (any, error), out any) error {
	if !validKey(key) || !p.Valid() {
		return ErrInput
	}
	operation := requestHash([]string{p.Issuer, p.Subject, action, id, key})
	return s.repo.Transaction(ctx, func(tx Transaction) error {
		if err := tx.Lock("operation:" + operation); err != nil {
			return err
		}
		if err := guard(tx); err != nil {
			return err
		}
		previous, err := tx.Idempotency(operation)
		if err == nil && previous.ExpiresAt.After(s.now()) {
			matched := previous.Digest == hash
			if !matched && legacyDigest != "" && !strings.HasPrefix(previous.Digest, createDigestVersionPrefix) {
				matched = previous.Digest == legacyDigest
			}
			if !matched {
				return ErrConflict
			}
			if json.Unmarshal(previous.Result, out) != nil {
				return ErrUnavailable
			}
			return nil
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		result, err := apply(tx)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return ErrUnavailable
		}
		if err = tx.SaveIdempotency(Idempotency{Key: operation, Digest: hash, Result: encoded, ExpiresAt: s.now().Add(24 * time.Hour)}); err != nil {
			return err
		}
		return json.Unmarshal(encoded, out)
	})
}
func (s *Service) emit(ctx context.Context, tx Transaction, p Principal, kind, id string, revision int64) error {
	return s.emitScoped(ctx, tx, p, kind, id, revision, "success", "*")
}
func (s *Service) emitScoped(ctx context.Context, tx Transaction, p Principal, kind, id string, revision int64, result, school string) error {
	if school == "" {
		school = "*"
	}
	return tx.Event(Event{ID: newID(), Type: kind, ObjectID: id, Revision: revision, Time: s.now(), Actor: p, TraceParent: TraceParentFromContext(ctx), SchoolID: eventSchoolID(Protection{Scope: school}), AuditResult: result, AuditSchool: school})
}

func validateInstance(v Instance, now time.Time) bool {
	if v.PersonalReserve < 0 || v.PersonalReserve > 1<<60 || v.SafetyMargin < 0 || v.SafetyMargin > 1<<60 {
		return false
	}
	if !validID(v.ID) || !validID(v.Adapter) || !validID(v.OwnerDomain) || !validID(v.CredentialRef) || len(v.Root) < 1 || len(v.Root) > 1024 || v.Limit < 0 || v.Limit > 1<<60 || v.CredentialRevision < 1 || (v.State != "revoked" && !v.ExpiresAt.After(now)) || len(v.Admissions) > 64 {
		return false
	}
	if v.Ownership != "contributor" {
		return false
	}
	if v.State != "active" && v.State != "paused" && v.State != "draining" && v.State != "revoked" {
		return false
	}
	seen := map[string]bool{}
	for _, a := range v.Admissions {
		k := a.Class + "/" + a.Scope
		if !validClass(a.Class) || !validID(a.Scope) || seen[k] || (v.State != "revoked" && !a.ExpiresAt.After(now)) || a.ExpiresAt.After(v.ExpiresAt) {
			return false
		}
		seen[k] = true
	}
	return true
}

// Register verifies account identity before accepting administrative placement
// claims. An alias or a second directory under the same account cannot add capacity.
func (s *Service) Register(ctx context.Context, p Principal, key string, v Instance) (Instance, error) {
	var result Instance
	if !validID(v.ID) || v.Revision != 0 || v.FallbackLimit != 0 || v.AlertPercent != 0 || v.Adapter == "cos" || v.Trusted || v.TrustConsent != nil || v.ContributionControl != nil || v.ContributionLevels != nil || v.ContributionApproval != "" {
		return result, ErrInput
	}
	guard := func(Transaction) error { return s.authorize(ctx, p, "storage.instances.manage", v.ID, Protection{}) }
	request := v
	if hit, err := s.checkIdempotency(ctx, p, "storage.instances.register", v.ID, key, request, guard, &result); err != nil || hit {
		return result, err
	}
	if v.State != "paused" || v.Limit != 0 || !validateInstance(v, s.now()) {
		return result, ErrInput
	}
	evidence, err := s.verifier.Verify(ctx, v)
	if err != nil {
		return result, err
	}
	if evidence.AccountDomain == "" || len(evidence.AccountDomain) > 256 || !evidence.validQuota(s.now()) {
		return result, ErrUnavailable
	}
	err = s.mutation(ctx, p, "storage.instances.register", v.ID, key, request, guard, func(tx Transaction) (any, error) {
		if err := tx.Lock("instance-registry"); err != nil {
			return nil, err
		}
		instances, err := tx.Instances(100, "")
		if err != nil {
			return nil, err
		}
		if len(instances) >= 100 {
			return nil, ErrCapacity
		}
		if err := tx.Lock("instance:" + v.ID); err != nil {
			return nil, err
		}
		_, err = tx.Instance(v.ID)
		if err == nil {
			return nil, ErrConflict
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		v.AccountDomain = evidence.AccountDomain
		v.Used = 0
		v.Reserved = 0
		v.Revision = 1
		v.QuotaRevision = 0
		s.saveQuotaEvidence(&v, evidence)
		if v.Ownership == "contributor" {
			policy, err := readAdmissionPolicy(tx)
			if err != nil {
				return nil, err
			}
			if levels := policy.levels(v); !slices.Equal(levels, v.effectiveContributionLevels()) {
				v.ContributionLevels = &levels
			}
		}
		if err := tx.SaveInstance(v); err != nil {
			return nil, err
		}
		return v, s.emit(ctx, tx, p, "storage.instance.registered", v.ID, v.Revision)
	}, &result)
	return result, err
}

// The provider call runs outside the transaction. A concurrent sample or
// transfer owns newer ledger evidence even if no reservation remains at commit.
func (s *Service) applyQuotaEvidence(current *Instance, before Instance, sample InstanceEvidence) {
	if !sample.validQuota(s.now()) || !current.quotaLedgerMatches(before) {
		return
	}
	s.saveQuotaEvidence(current, sample)
}

func (s *Service) UpdateInstance(ctx context.Context, p Principal, key string, v Instance) (Instance, error) {
	var result Instance
	if !validID(v.ID) || v.Revision < 1 {
		return result, ErrInput
	}
	guard := func(Transaction) error { return s.authorize(ctx, p, "storage.instances.manage", v.ID, Protection{}) }
	if hit, err := s.checkIdempotency(ctx, p, "storage.instances.update", v.ID, key, v, guard, &result); err != nil || hit {
		return result, err
	}
	if !validateInstance(v, s.now()) {
		return result, ErrInput
	}
	// Every renewal or credential change is revalidated with the provider. A
	// caller cannot extend authorization by changing only a timestamp.
	var evidence InstanceEvidence
	var before Instance
	verified := false
	if v.Authorized && v.State != "revoked" {
		err := s.repo.Transaction(ctx, func(tx Transaction) error {
			var err error
			before, err = tx.Instance(v.ID)
			return err
		})
		if err != nil {
			return result, err
		}
		if before.Revision != v.Revision {
			return result, ErrConflict
		}
		evidence, err = s.verifier.Verify(ctx, v)
		if err != nil {
			return result, err
		}
		if evidence.AccountDomain != v.AccountDomain || evidence.VerifiedAt.Before(s.now().Add(-time.Minute)) || evidence.VerifiedAt.After(s.now().Add(time.Minute)) {
			return result, ErrDenied
		}
		verified = true
	}
	err := s.mutation(ctx, p, "storage.instances.update", v.ID, key, v, guard, func(tx Transaction) (any, error) {
		old, err := tx.Instance(v.ID)
		if err != nil {
			return nil, err
		}
		if old.Revision != v.Revision {
			return nil, ErrConflict
		}
		if old.IsFallback() {
			return nil, ErrDenied
		}
		if old.Adapter != v.Adapter || old.AccountDomain != v.AccountDomain || old.Root != v.Root || old.Ownership != v.Ownership || old.OwnerDomain != v.OwnerDomain || v.CredentialRevision < old.CredentialRevision || (old.CredentialRef != v.CredentialRef && v.CredentialRevision == old.CredentialRevision) {
			return nil, ErrInput
		}
		v.Trusted, v.TrustConsent = old.Trusted, old.TrustConsent
		v.ProviderFree = old.ProviderFree
		v.ContributionControl = old.ContributionControl
		v.ContributionLevels = old.ContributionLevels
		v.ContributionApproval = old.ContributionApproval
		if old.ContributionControl != nil {
			v.Limit = old.Limit
			v.PersonalReserve = old.PersonalReserve
		}
		v.QuotaRevision = old.QuotaRevision
		v.QuotaObservation = old.QuotaObservation
		v.Used = old.Used
		v.Reserved = old.Reserved
		v.QuotaExpiresAt = old.QuotaExpiresAt
		if verified {
			s.applyQuotaEvidence(&v, before, evidence)
		}
		v.Revision++
		if v.Limit < v.Used+v.Reserved && v.State == "active" {
			v.State = "paused"
		}
		if err := tx.SaveInstance(v); err != nil {
			return nil, err
		}
		return v, s.emit(ctx, tx, p, "storage.instance.updated", v.ID, v.Revision)
	}, &result)
	return result, err
}

func (s *Service) readTx(ctx context.Context, f func(Transaction) error) error {
	if rr, ok := s.repo.(ReadRepository); ok {
		return rr.ReadTransaction(ctx, f)
	}
	return s.repo.Transaction(ctx, f)
}

func (s *Service) Instances(ctx context.Context, p Principal, limit int, after string) ([]Instance, error) {
	if limit < 1 || limit > 100 {
		return nil, ErrInput
	}
	if err := s.authorize(ctx, p, "storage.instances.read", "", Protection{}); err != nil {
		return nil, err
	}
	var out []Instance
	err := s.readTx(ctx, func(tx Transaction) error { var err error; out, err = tx.Instances(limit, after); return err })
	return out, err
}

// PurgeRevokedCustodyInstance removes a revoked, completely empty contributor
// instance from the ledger so its custody binding and account claim can be released.
func (s *Service) PurgeRevokedCustodyInstance(ctx context.Context, p Principal, id, ownerDomain, key string) error {
	if !validID(id) || !validID(ownerDomain) {
		return ErrInput
	}
	var out struct {
		Deleted bool `json:"deleted"`
	}
	guard := func(Transaction) error {
		return s.authorize(ctx, p, "storage.instances.manage", id, Protection{})
	}
	return s.mutation(ctx, p, "storage.instances.purge", id, key, ownerDomain, guard, func(tx Transaction) (any, error) {
		if err := tx.Lock("instance-registry"); err != nil {
			return nil, err
		}
		if err := tx.Lock("instance:" + id); err != nil {
			return nil, err
		}
		i, err := tx.Instance(id)
		if errors.Is(err, ErrNotFound) {
			return struct {
				Deleted bool `json:"deleted"`
			}{Deleted: true}, nil
		}
		if err != nil {
			return nil, err
		}
		if i.Ownership != "contributor" || i.OwnerDomain != ownerDomain {
			return nil, ErrDenied
		}
		if i.Authorized || i.State != "revoked" || i.Used != 0 || i.Reserved != 0 {
			return nil, ErrConflict
		}
		remaining, err := tx.InstanceReplicas(id)
		if err != nil {
			return nil, err
		}
		if remaining != 0 {
			return nil, ErrConflict
		}
		if err := tx.DeleteRevokedInstance(id); err != nil {
			return nil, err
		}
		if err := s.emit(ctx, tx, p, "storage.instance.purged", id, i.Revision+1); err != nil {
			return nil, err
		}
		return struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}, nil
	}, &out)
}

type CreateRequest struct {
	ReserveFor   *Protection `json:"reserve_for,omitempty"`
	Deduplicate  bool        `json:"deduplicate,omitempty"`
	ReuseFrom    string      `json:"reuse_from,omitempty"`
	ContentGroup string      `json:"-"`
	ClientKey    string      `json:"client_key,omitempty"`
	Size         int64       `json:"size"`
	SHA256       string      `json:"sha256"`
	Protection   Protection  `json:"protection"`
	Policy       Policy      `json:"policy"`
}
type Status struct {
	VerifiedCOSOnly bool       `json:"verified_cos_only,omitempty"`
	ID              string     `json:"id"`
	Size            int64      `json:"size"`
	SHA256          string     `json:"sha256"`
	Protection      Protection `json:"protection"`
	Policy          Policy     `json:"policy"`
	Revision        int64      `json:"revision"`
	State           string     `json:"state"`
	Published       bool       `json:"published"`
	Healthy         int        `json:"healthy"`
	Desired         int        `json:"desired"`
}

// CanReference distinguishes an approved single-COS placement from two physical replicas.
func (s Status) CanReference() bool {
	return s.Healthy >= max(2, s.Policy.Publish) || s.VerifiedCOSOnly && s.Healthy == 1 && s.Policy.Publish == 2
}

func (s *Service) Create(ctx context.Context, p Principal, key string, r CreateRequest) (Status, error) {
	var out Status
	if r.Deduplicate {
		return s.createContent(ctx, p, key, r)
	}
	if r.ReserveFor != nil && (*r.ReserveFor != r.Protection || !r.ReserveFor.Valid()) {
		return out, ErrInput
	}
	if r.ReuseFrom != "" {
		return out, ErrInput
	}
	rawReq := r
	if r.Policy == (Policy{}) {
		pDefault, err := s.defaultPolicy(ctx)
		if err != nil {
			return out, err
		}
		r.Policy = pDefault
	}
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return out, err
	}
	if r.Size < 1 || r.Size > s.cfg.MaxObjectSize || !digest.MatchString(r.SHA256) || !r.Protection.Valid() || !r.Policy.Valid() || r.ClientKey != "" && !validID(r.ClientKey) {
		return out, ErrInput
	}
	createDigest := createRequestHash(rawReq)
	legacyDigest := legacyCreateDigest(rawReq)
	err = s.mutationWithDigest(ctx, p, "storage.objects.create", "", key, createDigest, legacyDigest, func(tx Transaction) error { return s.authorize(ctx, p, "storage.objects.create", "", r.Protection) }, func(tx Transaction) (any, error) {
		o := Object{ContentGroup: r.ContentGroup, ID: newID(), Owner: p, Size: r.Size, SHA256: r.SHA256, Protection: r.Protection, Policy: r.Policy, Revision: 1, State: "pending", CreatedAt: s.now(), References: []Reference{}}
		if r.ClientKey != "" {
			o.ID = requestHash([]string{"client-object", p.Issuer, p.Subject, r.ClientKey})
			o.CreationHash = createDigest
			if err := tx.Lock("object:" + o.ID); err != nil {
				return nil, err
			}
			existing, err := tx.Object(o.ID)
			if err == nil {
				if existing.Owner != p || !matchesCreateDigest(existing.CreationHash, rawReq) {
					return nil, ErrConflict
				}
				action := "storage.objects.read"
				if r.ContentGroup != "" && existing.ContentGroup == r.ContentGroup {
					action = "storage.objects.create"
				}
				if err := s.authorize(ctx, p, action, existing.ID, existing.Protection); err != nil {
					return nil, err
				}
				return s.status(tx, existing, marginFloor)
			}
			if !errors.Is(err, ErrNotFound) {
				return nil, err
			}
		}
		if err := s.initializeVersion(tx, &o); err != nil {
			return nil, err
		}
		if err := tx.SaveObject(o); err != nil {
			return nil, err
		}
		if r.ReserveFor != nil {
			if err := s.reserveMinimum(tx, marginFloor, o); err != nil {
				return nil, err
			}
		}
		if err := s.emitScoped(ctx, tx, p, "storage.object.created", o.ID, o.Revision, "success", o.Protection.Scope); err != nil {
			return nil, err
		}
		return s.status(tx, o, marginFloor)
	}, &out)
	return out, err
}
func (s *Service) objectGuard(ctx context.Context, tx Transaction, p Principal, action, id string) (Object, error) {
	if !validID(id) {
		return Object{}, ErrInput
	}
	if err := tx.Lock("object:" + id); err != nil {
		return Object{}, err
	}
	o, err := tx.Object(id)
	if err != nil {
		return o, err
	}
	return o, s.authorize(ctx, p, action, id, o.Protection)
}
func (s *Service) statusFromLoaded(o Object, replicas []Replica, lookup func(string) (Instance, error), now time.Time, candidates func() ([]Instance, error), marginFloor int64) (Status, error) {
	count := 0
	verifiedFallback := false
	seen := newIndependentSet()
	for _, r := range replicas {
		if r.State != "healthy" || r.ObjectRevision != o.Revision || r.VerifiedAt.Before(now.Add(-s.cfg.VerificationAge)) {
			continue
		}
		i, err := lookup(r.InstanceID)
		if err != nil {
			return Status{}, err
		}
		if !healthyVerifiedReplica(r, o, i, now, s.cfg.VerificationAge) || seen.seen(i) {
			continue
		}
		seen.add(i)
		verifiedFallback = verifiedFallback || i.IsFallback()
		count++
	}
	single := count == 1 && verifiedFallback && o.Policy.Publish == 2
	if single {
		for _, r := range replicas {
			if !r.Reserved || r.State == "deleted" || r.State == "cleanup" {
				continue
			}
			i, e := lookup(r.InstanceID)
			if e != nil {
				return Status{}, e
			}
			if ordinaryReservationActive(r, o, i, now) {
				single = false
				break
			}
		}
	}
	if single {
		items, err := candidates()
		if err != nil {
			return Status{}, err
		}
		for _, i := range items {
			if !i.IsFallback() && applySafetyMarginFloor(i, marginFloor).CanWrite(o.Protection, o.storedBytes(), now) {
				single = false
				break
			}
		}
	}
	state := o.State
	if state != "deleting" && state != "deleted" {
		state = "pending"
		if count >= o.Policy.Target {
			state = "ready"
		} else if o.Published || single || count >= o.Policy.Publish {
			state = "degraded"
		}
		if o.Published && count == 0 {
			state = "unavailable"
		}
	}
	return Status{ID: o.ID, Size: o.Size, SHA256: o.SHA256, Protection: o.Protection, Policy: o.Policy, Revision: o.Revision, State: state, Published: o.Published, Healthy: count, Desired: o.Policy.Target, VerifiedCOSOnly: single}, nil
}
func (s *Service) status(tx Transaction, o Object, marginFloor int64) (Status, error) {
	replicas, err := tx.Replicas(o.ID)
	if err != nil {
		return Status{}, err
	}
	return s.statusFromLoaded(o, replicas, tx.Instance, s.now(), func() ([]Instance, error) { return tx.Instances(100, "") }, marginFloor)
}
func (s *Service) statusSnapshot(tx Transaction, o Object, marginFloor int64) (Status, error) {
	replicas, err := tx.Replicas(o.ID)
	if err != nil {
		return Status{}, err
	}
	return s.statusFromLoaded(o, replicas, tx.InstanceSnapshot, s.now(), func() ([]Instance, error) { return tx.Instances(100, "") }, marginFloor)
}
func (s *Service) Status(ctx context.Context, p Principal, id string) (Status, error) {
	return s.statusWithAction(ctx, p, id, "storage.objects.read")
}
func (s *Service) statusWithAction(ctx context.Context, p Principal, id, action string) (Status, error) {
	if contentID(id) {
		return s.contentStatusAction(ctx, p, id, action)
	}
	if !validID(id) {
		return Status{}, ErrInput
	}
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return Status{}, err
	}
	var out Status
	err = s.readTx(ctx, func(tx Transaction) error {
		o, err := tx.ObjectSnapshot(id)
		if err != nil {
			return err
		}
		if err := s.authorize(ctx, p, action, id, o.Protection); err != nil {
			return err
		}
		out, err = s.statusSnapshot(tx, o, marginFloor)
		return err
	})
	return out, err
}
func (s *Service) Reference(ctx context.Context, p Principal, id, key string, ref Reference, attach bool) (Status, error) {
	if contentID(id) {
		return s.contentReference(ctx, p, id, key, ref, attach)
	}
	var out Status
	var o Object
	if !validID(ref.Module) || !validID(ref.ID) {
		return out, ErrInput
	}
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return out, err
	}
	action := "storage.references.release"
	if attach {
		action = "storage.references.attach"
	}
	err = s.mutation(ctx, p, action, id, key, ref, func(tx Transaction) error {
		var err error
		o, err = s.objectGuard(ctx, tx, p, action, id)
		if err != nil {
			return err
		}
		return s.authorize(ctx, p, action, ref.Module+":"+ref.ID, o.Protection)
	}, func(tx Transaction) (any, error) {
		if o.State == "deleted" || o.State == "deleting" {
			return nil, ErrConflict
		}
		// The module owning the reference must be authorized independently of the object.
		if err := s.authorize(ctx, p, action, ref.Module+":"+ref.ID, o.Protection); err != nil {
			return nil, err
		}
		index := -1
		for n, r := range o.References {
			if r == ref {
				index = n
				break
			}
		}
		status, err := s.status(tx, o, marginFloor)
		if err != nil {
			return nil, err
		}
		if attach {
			if !status.CanReference() {
				return nil, ErrUnavailable
			}
			if len(o.References) >= 1000 && index < 0 {
				return nil, ErrCapacity
			}
			if index < 0 {
				o.References = append(o.References, ref)
			}
			o.Published = true
		} else if index >= 0 {
			o.References = append(o.References[:index], o.References[index+1:]...)
		}
		if err := tx.SaveObject(o); err != nil {
			return nil, err
		}
		if err := s.emitScoped(ctx, tx, p, action, o.ID, o.Revision, "success", o.Protection.Scope); err != nil {
			return nil, err
		}
		return s.status(tx, o, marginFloor)
	}, &out)
	return out, err
}

func (s *Service) Delete(ctx context.Context, p Principal, id, key string, revision int64) (Status, error) {
	if contentID(id) {
		return s.deleteContent(ctx, p, id, key, revision)
	}
	return s.deleteObject(ctx, p, id, key, revision, false)
}
func (s *Service) deleteObject(ctx context.Context, p Principal, id, key string, revision int64, ownedContent bool) (Status, error) {
	var out Status
	var o Object
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return out, err
	}
	err = s.mutation(ctx, p, "storage.objects.delete", id, key, revision, func(tx Transaction) error {
		var err error
		o, err = s.objectGuard(ctx, tx, p, "storage.objects.delete", id)
		return err
	}, func(tx Transaction) (any, error) {
		if o.ContentGroup != "" && !ownedContent {
			return nil, ErrDenied
		}
		if o.Revision != revision || len(o.References) > 0 {
			return nil, ErrConflict
		}
		if o.State == "deleted" || o.State == "deleting" {
			return s.status(tx, o, marginFloor)
		}
		o.State = "deleting"
		o.Revision++
		if err := tx.SaveObject(o); err != nil {
			return nil, err
		}
		replicas, err := tx.Replicas(id)
		if err != nil {
			return nil, err
		}
		remaining := 0
		for _, r := range replicas {
			if r.State == "deleted" {
				continue
			}
			remaining++
			r.State = "cleanup"
			if err := tx.SaveReplica(r); err != nil {
				return nil, err
			}
			if err := s.enqueue(tx, o.ID, r.ID, "delete"); err != nil {
				return nil, err
			}
		}
		if remaining == 0 {
			o.State = "deleted"
			if err := tx.SaveObject(o); err != nil {
				return nil, err
			}
		}
		if err := s.emitScoped(ctx, tx, p, "storage.object.deleting", o.ID, o.Revision, "success", o.Protection.Scope); err != nil {
			return nil, err
		}
		return s.status(tx, o, marginFloor)
	}, &out)
	return out, err
}
func (s *Service) ChangeProtection(ctx context.Context, p Principal, id, key string, revision int64, protection Protection) (Status, error) {
	if contentID(id) {
		return s.changeContentProtection(ctx, p, id, key, revision, protection)
	}
	var out Status
	var o Object
	if !protection.Valid() {
		return out, ErrInput
	}
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return out, err
	}
	err = s.mutation(ctx, p, "storage.protection.change", id, key, struct {
		Revision   int64
		Protection Protection
	}{revision, protection}, func(tx Transaction) error {
		var err error
		o, err = s.objectGuard(ctx, tx, p, "storage.protection.change", id)
		if err != nil {
			return err
		}
		return s.authorize(ctx, p, "storage.protection.assign", id, protection)
	}, func(tx Transaction) (any, error) {
		if o.ContentGroup != "" {
			return nil, ErrDenied
		}
		if o.Revision != revision || o.State == "deleting" || o.State == "deleted" {
			return nil, ErrConflict
		}
		if protection != o.Protection && (protection.Class == "restricted" || o.Protection.Class == "restricted") {
			return nil, ErrConflict
		}
		// Cross-business references require a separate object/version before changing requirements.
		if len(o.References) > 0 {
			return nil, ErrConflict
		}
		replicas, err := tx.Replicas(id)
		if err != nil {
			return nil, err
		}
		// Making controlled content public must not erase its verified source.
		// A controlled staging instance can be admitted to both classifications;
		// otherwise migration requires a separate object and explicit transfer.
		retained := false
		for _, r := range replicas {
			i, err := tx.Instance(r.InstanceID)
			if err != nil {
				return nil, err
			}
			if r.State == "healthy" && r.ObjectRevision == o.Revision && !r.VerifiedAt.Before(s.now().Add(-s.cfg.VerificationAge)) && i.Allows(o.Protection, s.now()) && i.Allows(protection, s.now()) {
				retained = true
			}
		}
		// Restricting previously public content still stops incompatible delivery
		// immediately; preservation must not postpone that security decision.
		if !o.Protection.Public && protection.Public && len(replicas) > 0 && !retained {
			return nil, ErrUnavailable
		}
		o.Protection = protection
		o.Revision++
		o.Published = false
		for _, r := range replicas {
			i, err := tx.Instance(r.InstanceID)
			if err != nil {
				return nil, err
			}
			if r.State == "healthy" && i.Allows(protection, s.now()) {
				r.ObjectRevision = o.Revision
			} else if r.State != "deleted" {
				r.State = "cleanup"
			}
			if err := tx.SaveReplica(r); err != nil {
				return nil, err
			}
			if r.State == "cleanup" {
				if err := s.enqueue(tx, o.ID, r.ID, "delete"); err != nil {
					return nil, err
				}
			}
		}
		if err := tx.SaveObject(o); err != nil {
			return nil, err
		}
		if err := s.emitScoped(ctx, tx, p, "storage.protection.changed", o.ID, o.Revision, "success", o.Protection.Scope); err != nil {
			return nil, err
		}
		return s.status(tx, o, marginFloor)
	}, &out)
	return out, err
}
func (s *Service) enqueue(tx Transaction, objectID, replicaID, kind string) error {
	if kind == "delete" {
		// Deletion supersedes a queued copy or verification. In-flight work stays
		// fenced by the object's current revision and the existing cleanup intent.
		for _, previousKind := range []string{"replicate", "verify"} {
			old, err := tx.Job(requestHash([]string{objectID, replicaID, previousKind}))
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if old.State == "pending" || old.State == "blocked" {
				old.State = "done"
				old.CompletedAt = s.now()
				old.ErrorCode = ""
				if err = tx.SaveJob(old); err != nil {
					return err
				}
			}
		}
	}
	id := requestHash([]string{objectID, replicaID, kind})
	replicas, err := tx.Replicas(objectID)
	if err != nil {
		return err
	}
	r, err := findReplica(replicas, replicaID)
	if err != nil {
		return err
	}
	existing, err := tx.Job(id)
	if err == nil && (existing.State == "pending" || existing.State == "running" || existing.State == "blocked") && existing.Intent == r.Intent && existing.ObjectRevision == r.ObjectRevision && existing.InstanceRevision == r.InstanceRevision && existing.CredentialRevision == r.CredentialRevision {
		return nil
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	err = s.queue(tx, Job{ID: id, ObjectID: objectID, ReplicaID: replicaID, Intent: r.Intent, ObjectRevision: r.ObjectRevision, InstanceRevision: r.InstanceRevision, CredentialRevision: r.CredentialRevision, Kind: kind, State: "pending", Generation: existing.Generation + 1, AvailableAt: s.now()})
	// Cleanup and verification intent lives in object/replica state. A full
	// runnable queue must not undo a deletion or classification change.
	if errors.Is(err, ErrCapacity) {
		return nil
	}
	return err
}

func (s *Service) queue(tx Transaction, j Job) error {
	if err := tx.Lock("queue-budget"); err != nil {
		return err
	}
	count, err := tx.OutstandingJobs(j.ID, s.cfg.MaxOutstandingJobs)
	if err != nil {
		return err
	}
	if count >= s.cfg.MaxOutstandingJobs {
		return ErrCapacity
	}
	return tx.SaveJob(j)
}
func findReplica(replicas []Replica, id string) (Replica, error) {
	for _, r := range replicas {
		if r.ID == id {
			return r, nil
		}
	}
	return Replica{}, ErrNotFound
}
func errorCode(err error) string {
	for _, e := range []error{ErrInput, ErrDenied, ErrNotFound, ErrConflict, ErrCapacity, ErrIntegrity, ErrStale, ErrUnknown, ErrChallenge} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	if errors.Is(err, context.Canceled) {
		return "storage_cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "storage_timeout"
	}
	return ErrUnavailable.Error()
}
func (s Status) String() string {
	return fmt.Sprintf("storage object %s: %s (%d/%d)", s.ID, s.State, s.Healthy, s.Desired)
}
