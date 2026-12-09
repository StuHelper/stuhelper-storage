package storage

import (
	"context"
	"errors"
	"sort"
	"time"
)

type independentSet map[string]bool

func newIndependentSet() independentSet {
	return independentSet{}
}

func (m independentSet) seen(i Instance) bool {
	return m[i.AccountDomain]
}

func (m independentSet) add(i Instance) {
	m[i.AccountDomain] = true
}

func healthyVerifiedReplica(r Replica, o Object, i Instance, now time.Time, verificationAge time.Duration) bool {
	return r.State == "healthy" && r.ObjectRevision == o.Revision && r.CredentialRevision == i.CredentialRevision && !r.VerifiedAt.Before(now.Add(-verificationAge)) && i.Allows(o.Protection, now)
}

func lockCandidateInstances(tx Transaction, copies ...[]Replica) ([]Instance, map[string]Instance, error) {
	candidates, err := tx.Instances(100, "")
	if err != nil {
		return nil, nil, err
	}
	ids := map[string]bool{}
	for _, i := range candidates {
		ids[i.ID] = true
	}
	for _, replicas := range copies {
		for _, r := range replicas {
			ids[r.InstanceID] = true
		}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	instances := make(map[string]Instance, len(ordered))
	for _, id := range ordered {
		i, err := tx.Instance(id)
		if err != nil {
			return nil, nil, err
		}
		instances[id] = i
	}
	for n, i := range candidates {
		candidates[n] = instances[i.ID]
	}
	return candidates, instances, nil
}

func reserveReplica(tx Transaction, o Object, i *Instance, id, state string) (Replica, error) {
	if id == "" {
		id = newID()
	}
	r := Replica{
		ID: id, ObjectID: o.ID, InstanceID: i.ID, Intent: newID(), State: state,
		ObjectRevision: o.Revision, InstanceRevision: i.Revision, CredentialRevision: i.CredentialRevision,
		Size: o.storedBytes(), Reserved: true,
	}
	i.Reserved += r.Size
	if err := tx.SaveInstance(*i); err != nil {
		return Replica{}, err
	}
	return r, tx.SaveReplica(r)
}

// plan locks the bounded candidate set in a stable order before reserving any
// bytes. Every process shares the same PostgreSQL ledger and uniqueness checks.
func (s *Service) plan(tx Transaction, marginFloor int64, o Object, maximum int) ([]Replica, error) {
	if o.State == "deleting" || o.State == "deleted" {
		return nil, ErrConflict
	}
	replicas, err := tx.Replicas(o.ID)
	if err != nil {
		return nil, err
	}
	candidates, instances, err := lockCandidateInstances(tx, replicas)
	if err != nil {
		return nil, err
	}
	seen := newIndependentSet()
	byInstance := map[string]Replica{}
	count := 0
	for _, r := range replicas {
		byInstance[r.InstanceID] = r
		i := instances[r.InstanceID]
		if r.State == "deleted" {
			continue
		}
		seen.add(i)
		if (r.State == "healthy" || r.State == "held" || r.State == "reserved" || r.State == "writing" || r.State == "unknown") && !i.Draining(s.now()) && r.ObjectRevision == o.Revision && i.Allows(o.Protection, s.now()) && r.CredentialRevision == i.CredentialRevision {
			count++
		}
	}
	out := []Replica{}
	// List order is stable within each tier. Only buy COS capacity to meet
	// the first-reference threshold, never to supply the optional third copy.
	sort.SliceStable(candidates, func(a, b int) bool { return !candidates[a].IsFallback() && candidates[b].IsFallback() })
	for _, i := range candidates {
		if i.IsFallback() && count >= o.Policy.Publish {
			continue
		}
		if count >= o.Policy.Target || len(out) >= maximum {
			break
		}
		if seen.seen(i) || !applySafetyMarginFloor(i, marginFloor).CanWrite(o.Protection, o.storedBytes(), s.now()) {
			continue
		}
		previous := byInstance[i.ID]
		if previous.ID != "" && previous.State != "deleted" {
			continue
		}
		r, err := reserveReplica(tx, o, &i, previous.ID, "reserved")
		if err != nil {
			return nil, err
		}
		seen.add(i)
		out = append(out, r)
		count++
	}
	return out, nil
}

type MaintenanceResult struct {
	Processed  int    `json:"processed"`
	NextCursor string `json:"next_cursor"`
}

// Reconcile is bounded and resumable. Expired unreferenced uploads are tombstoned;
// no operation recursively deletes a provider directory or personal files.
func (s *Service) Reconcile(ctx context.Context, p Principal, limit int, after string) (MaintenanceResult, error) {
	result := MaintenanceResult{}
	if limit < 1 || limit > 100 {
		return result, ErrInput
	}
	if err := s.authorize(ctx, p, "storage.maintenance", "", Protection{}); err != nil {
		return result, err
	}
	marginFloor, err := s.instanceSafetyMarginFloor(ctx)
	if err != nil {
		return result, err
	}
	var cleanupErr error
	if after == "" {
		cleanupErr = s.cleanupContents(ctx, p, limit)
	}
	var objects []Object
	err = s.readTx(ctx, func(tx Transaction) error { var err error; objects, err = tx.ActiveObjects(limit, after); return err })
	if err != nil {
		return result, err
	}
	for _, snapshot := range objects {
		err = s.repo.Transaction(ctx, func(tx Transaction) error {
			if err := tx.Lock("object:" + snapshot.ID); err != nil {
				return err
			}
			o, err := tx.Object(snapshot.ID)
			if err != nil {
				return err
			}
			if err := s.authorize(ctx, p, "storage.maintenance", o.ID, o.Protection); err != nil {
				return err
			}
			if o.State == "deleted" {
				return nil
			}
			replicas, err := tx.Replicas(o.ID)
			if err != nil {
				return err
			}
			candidates, err := tx.Instances(100, "")
			if err != nil {
				return err
			}
			snapByID := make(map[string]Instance, len(candidates))
			for _, candidate := range candidates {
				snapByID[candidate.ID] = candidate
			}
			for _, replica := range replicas {
				if _, ok := snapByID[replica.InstanceID]; !ok {
					inst, e := tx.InstanceSnapshot(replica.InstanceID)
					if e != nil {
						return e
					}
					snapByID[replica.InstanceID] = inst
				}
			}
			now := s.now()
			expired := o.State != "deleting" && o.ContentGroup == "" && len(o.References) == 0 && now.Sub(o.CreatedAt) >= 24*time.Hour
			needsReplicaAction := o.State == "deleting" || expired
			revisionOrCorrupt := false
			drainingHealthy := false
			plannedCount := 0
			for _, r := range replicas {
				if r.State == "deleted" {
					continue
				}
				i := snapByID[r.InstanceID]
				if (r.State == "healthy" || r.State == "held" || r.State == "reserved" || r.State == "writing" || r.State == "unknown") && !i.Draining(now) && r.ObjectRevision == o.Revision && i.Allows(o.Protection, now) && r.CredentialRevision == i.CredentialRevision {
					plannedCount++
				}
				if i.Authorized && i.State != "revoked" && i.ExpiresAt.After(now) && (i.CredentialRevision != r.CredentialRevision || i.Revision != r.InstanceRevision) {
					needsReplicaAction = true
					revisionOrCorrupt = true
				}
				if r.State == "cleanup" || r.State == "corrupt" || r.State == "held" {
					needsReplicaAction = true
					revisionOrCorrupt = true
				}
				if i.Allows(o.Protection, now) && ((r.State == "healthy" && !r.VerifiedAt.After(now.Add(-s.cfg.VerificationAge/2))) || r.State == "checking") {
					needsReplicaAction = true
				}
				if i.Draining(now) && r.State == "healthy" {
					drainingHealthy = true
				}
				if !i.permitsContent(o.Protection, s.now()) {
					needsReplicaAction = true
					drainingHealthy = drainingHealthy || r.State == "healthy" || r.State == "checking"
				}
			}
			snapStatus, err := s.statusFromLoaded(o, replicas, func(id string) (Instance, error) { return snapByID[id], nil }, now, func() ([]Instance, error) { return candidates, nil }, marginFloor)
			if err != nil {
				return err
			}
			needsPlan := !expired && o.State != "deleting" && ((snapStatus.Healthy > 0 && plannedCount < o.Policy.Target) || revisionOrCorrupt)
			hasFallback := false
			for _, r := range replicas {
				if snapByID[r.InstanceID].IsFallback() && r.State == "healthy" {
					hasFallback = true
					break
				}
			}
			needsDrain := !expired && o.State != "deleting" && (drainingHealthy || hasFallback && snapStatus.Healthy > o.Policy.Publish)
			if !needsReplicaAction && !needsPlan && !needsDrain {
				return nil
			}
			// Lock only the required instances in strictly sorted ID order.
			ids := map[string]bool{}
			if needsPlan {
				for _, candidate := range candidates {
					ids[candidate.ID] = true
				}
			}
			for _, replica := range replicas {
				if needsPlan || replica.State != "deleted" {
					ids[replica.InstanceID] = true
				}
			}
			ordered := make([]string, 0, len(ids))
			for id := range ids {
				ordered = append(ordered, id)
			}
			sort.Strings(ordered)
			for _, id := range ordered {
				if _, err := tx.Instance(id); err != nil {
					return err
				}
			}
			remaining := 0
			for _, r := range replicas {
				if r.State != "deleted" {
					remaining++
				}
			}
			if o.State != "deleted" && o.State != "deleting" && o.ContentGroup == "" && len(o.References) == 0 && s.now().Sub(o.CreatedAt) >= 24*time.Hour {
				o.State = "deleting"
				if remaining == 0 {
					o.State = "deleted"
				}
				o.Revision++
				if err := tx.SaveObject(o); err != nil {
					return err
				}
				if err := s.emitScoped(ctx, tx, p, "storage.object.expired", o.ID, o.Revision, "success", o.Protection.Scope); err != nil {
					return err
				}
			}
			for n, r := range replicas {
				if r.State == "deleted" {
					continue
				}
				i, err := tx.Instance(r.InstanceID)
				if err != nil {
					return err
				}
				if !i.permitsContent(o.Protection, s.now()) && (r.State == "reserved" || r.State == "writing" || r.State == "unknown") {
					r.State = "cleanup"
					if err := tx.SaveReplica(r); err != nil {
						return err
					}
					replicas[n] = r
				}
				if i.Authorized && i.State != "revoked" && i.ExpiresAt.After(s.now()) && (i.CredentialRevision != r.CredentialRevision || i.Revision != r.InstanceRevision) {
					r.CredentialRevision = i.CredentialRevision
					r.InstanceRevision = i.Revision
					if r.State == "healthy" {
						r.State = "checking"
					}
					if err := tx.SaveReplica(r); err != nil {
						return err
					}
					replicas[n] = r
					if r.State == "reserved" || r.State == "writing" || r.State == "unknown" {
						kind := "replicate"
						if r.IssuedWrite {
							kind = "ingest"
						}
						if err := s.enqueue(tx, o.ID, r.ID, kind); err != nil {
							return err
						}
					}
				}
				if o.State == "deleting" || o.State == "deleted" || r.State == "cleanup" || r.State == "corrupt" {
					if r.State == "corrupt" {
						r.State = "cleanup"
						replicas[n] = r
						if err := tx.SaveReplica(r); err != nil {
							return err
						}
					}
					if err := s.enqueue(tx, o.ID, r.ID, "delete"); err != nil {
						return err
					}
					continue
				}
				if r.State == "held" && snapStatus.Healthy > 0 && i.Allows(o.Protection, s.now()) {
					if err := s.enqueue(tx, o.ID, r.ID, "replicate"); err != nil {
						return err
					}
				}
				if i.Allows(o.Protection, s.now()) && ((r.State == "healthy" && !r.VerifiedAt.After(s.now().Add(-s.cfg.VerificationAge/2))) || r.State == "checking") {
					if err := s.enqueue(tx, o.ID, r.ID, "verify"); err != nil {
						return err
					}
				}
			}
			if o.State == "deleting" && remaining == 0 {
				o.State = "deleted"
				return tx.SaveObject(o)
			}
			if o.State == "deleting" || o.State == "deleted" {
				return nil
			}
			if needsPlan {
				// Reserve only when at least one validated source is still available.
				// Ingest jobs without a source are reconciled, never fabricated from metadata.
				status, err := s.status(tx, o, marginFloor)
				if err != nil {
					return err
				}
				if status.Healthy == 0 {
					return nil
				}
				if err := tx.Lock("queue-budget"); err != nil {
					return err
				}
				queued, err := tx.OutstandingJobs("", s.cfg.MaxOutstandingJobs)
				if err != nil {
					return err
				}
				planned, err := s.plan(tx, marginFloor, o, min(o.Policy.Target, s.cfg.MaxOutstandingJobs-queued))
				if err != nil {
					return err
				}
				for _, r := range planned {
					if err := s.enqueue(tx, o.ID, r.ID, "replicate"); err != nil {
						return err
					}
				}
			}
			// Drain only after replacements are healthy. Revocation can happen sooner,
			// but does not grant permission to keep using the withdrawn credentials.
			replacements := 0
			contributionCopies := 0
			closingReplica := false
			var remainingReplicas []Replica
			for _, r := range replicas {
				if r.State == "deleted" {
					continue
				}
				i, err := tx.Instance(r.InstanceID)
				if err != nil {
					return err
				}
				if i.ClosureDraining && r.State == "healthy" {
					closingReplica = true
				}
				if !i.Draining(now) {
					remainingReplicas = append(remainingReplicas, r)
				}
				if r.State == "healthy" && !i.Draining(s.now()) && i.Allows(o.Protection, s.now()) && r.CredentialRevision == i.CredentialRevision && r.ObjectRevision == o.Revision && !r.VerifiedAt.Before(s.now().Add(-s.cfg.VerificationAge)) {
					replacements++
					if !i.IsFallback() {
						contributionCopies++
					}
				}
			}
			closureReady := false
			if closingReplica {
				// Evaluate publication with the departing replicas removed. This
				// also checks independent domains and the verified COS exception.
				after, err := s.statusFromLoaded(o, remainingReplicas, tx.Instance, now, func() ([]Instance, error) { return tx.Instances(100, "") }, marginFloor)
				if err != nil {
					return err
				}
				closureReady = after.Healthy >= o.Policy.Publish || after.VerifiedCOSOnly
			}
			if replacements >= o.Policy.Target || contributionCopies >= o.Policy.Publish || closureReady {
				for _, r := range replicas {
					if r.State == "deleted" {
						continue
					}
					i, err := tx.Instance(r.InstanceID)
					if err != nil {
						return err
					}
					policyWithdrawn := !i.permitsContent(o.Protection, s.now()) && (r.State == "healthy" || r.State == "checking")
					if (closureReady && i.ClosureDraining && r.State == "healthy") || (i.IsFallback() && contributionCopies >= o.Policy.Publish && r.State == "healthy") ||
						replacements >= o.Policy.Target && (policyWithdrawn || i.Draining(s.now()) && r.State == "healthy") {
						r.State = "cleanup"
						if err := tx.SaveReplica(r); err != nil {
							return err
						}
						if err := s.enqueue(tx, o.ID, r.ID, "delete"); err != nil {
							return err
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			s.observe("reconcile", snapshot.ID, "", err)
			result.NextCursor = snapshot.ID
			return result, err
		}
		result.Processed++
		result.NextCursor = snapshot.ID
	}
	if len(objects) < limit {
		result.NextCursor = ""
	}
	return result, cleanupErr
}

// RefreshInstance samples capacity only without outstanding writes. This avoids
// counting the same in-flight write both in provider usage and local reservations.
func (s *Service) RefreshInstance(ctx context.Context, p Principal, id string) error {
	if err := s.authorize(ctx, p, "storage.instances.manage", id, Protection{}); err != nil {
		s.observe("refresh_quota_precheck", id, "", err)
		return err
	}
	var snapshot Instance
	if err := s.repo.Transaction(ctx, func(tx Transaction) error {
		var err error
		snapshot, err = tx.Instance(id)
		if err != nil {
			return err
		}
		if snapshot.IsFallback() {
			return nil
		}
		if !snapshot.Authorized || snapshot.State == "revoked" || !snapshot.ExpiresAt.After(s.now()) {
			return ErrDenied
		}
		if err := checkHeldBudget(tx, snapshot); err != nil {
			return err
		}
		return nil
	}); err != nil {
		s.observe("refresh_quota_precheck", id, "", err)
		return err
	}
	if snapshot.IsFallback() {
		return nil
	}
	evidence, err := s.verifier.Verify(ctx, snapshot)
	if err == nil && (evidence.AccountDomain != snapshot.AccountDomain || !evidence.validQuota(s.now())) {
		err = ErrConflict
	}
	if err != nil {
		s.observe("refresh_quota_verify", id, "", err)
		// A provider timeout can consume the request deadline. Give the
		// fenced failure record a small, independent database budget.
		if errors.Is(ctx.Err(), context.Canceled) {
			return err
		}
		record, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if saveErr := s.finishQuotaRefresh(record, p, snapshot, nil); saveErr != nil {
			s.observe("refresh_quota_persist", id, "", saveErr)
		}
		return err
	}
	err = s.finishQuotaRefresh(ctx, p, snapshot, &evidence)
	if err != nil {
		s.observe("refresh_quota_persist", id, "", err)
	}
	return err
}

func (s *Service) finishQuotaRefresh(ctx context.Context, p Principal, snapshot Instance, evidence *InstanceEvidence) error {
	return s.repo.Transaction(ctx, func(tx Transaction) error {
		if err := s.authorize(ctx, p, "storage.instances.manage", snapshot.ID, Protection{}); err != nil {
			return err
		}
		i, err := tx.Instance(snapshot.ID)
		if err != nil {
			return err
		}
		if !i.Authorized || i.State == "revoked" || !i.ExpiresAt.After(s.now()) {
			return ErrDenied
		}
		if i.Revision != snapshot.Revision || i.QuotaRevision != snapshot.QuotaRevision || i.Reserved != snapshot.Reserved || i.Used != snapshot.Used || i.ProviderFree != snapshot.ProviderFree {
			return ErrConflict
		}
		if err := checkHeldBudget(tx, i); err != nil {
			return err
		}
		if evidence == nil {
			if i.QuotaObservation.ReadFailed {
				return nil
			}
			i.QuotaObservation.ReadFailed = true
		} else {
			s.saveQuotaEvidence(&i, *evidence)
		}
		return tx.SaveInstance(i)
	})
}

// A pre-upload hold cannot have changed provider usage. Any issued or
// ambiguous write still fences capacity sampling.
func checkHeldBudget(tx Transaction, i Instance) error {
	if i.Reserved == 0 {
		return nil
	}
	held, err := tx.HeldReservationBytes(i.ID)
	if err != nil {
		return err
	}
	if held != i.Reserved {
		return ErrConflict
	}
	return nil
}
