package storage

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/StuHelper/stuhelper-platform/policy"
)

const (
	PolicyInstanceSafetyMarginBytes = "storage.instance_safety_margin_bytes"
	PolicyTargetReplicas            = "storage.target_replicas"

	defaultInstanceSafetyMarginBytes int64 = 0
	maxInstanceSafetyMarginBytes     int64 = 1 << 50
	defaultTargetReplicas            int64 = 3
	minTargetReplicas                int64 = 2
	maxTargetReplicas                int64 = 5
)

// PolicyDescriptors returns the dynamic storage policies managed through the
// platform policy center.
func PolicyDescriptors() []policy.Descriptor {
	minMargin := int64(0)
	maxMargin := maxInstanceSafetyMarginBytes
	minTarget := minTargetReplicas
	maxTarget := maxTargetReplicas
	return []policy.Descriptor{
		{
			Key:            PolicyInstanceSafetyMarginBytes,
			Module:         "storage",
			Scope:          policy.Global,
			ValueType:      policy.Bytes,
			Unit:           "bytes",
			Default:        json.RawMessage(strconv.FormatInt(defaultInstanceSafetyMarginBytes, 10)),
			Min:            &minMargin,
			Max:            &maxMargin,
			TitleKey:       "policy.storage.instance_safety_margin_bytes.title",
			DescriptionKey: "policy.storage.instance_safety_margin_bytes.description",
		},
		{
			Key:            PolicyTargetReplicas,
			Module:         "storage",
			Scope:          policy.Global,
			ValueType:      policy.Int,
			Unit:           "replicas",
			Default:        json.RawMessage(strconv.FormatInt(defaultTargetReplicas, 10)),
			Min:            &minTarget,
			Max:            &maxTarget,
			TitleKey:       "policy.storage.target_replicas.title",
			DescriptionKey: "policy.storage.target_replicas.description",
		},
	}
}

func (s *Service) instanceSafetyMarginFloor(ctx context.Context) (int64, error) {
	if s.cfg.Policies == nil {
		return defaultInstanceSafetyMarginBytes, nil
	}
	v, err := (policy.Getter[int64]{Store: s.cfg.Policies, Key: PolicyInstanceSafetyMarginBytes}).Get(ctx, "")
	if err != nil || v < 0 || v > maxInstanceSafetyMarginBytes {
		return 0, ErrUnavailable
	}
	return v, nil
}

func (s *Service) defaultPolicy(ctx context.Context) (Policy, error) {
	if s.cfg.Policies == nil {
		return DefaultPolicy(), nil
	}
	target, err := (policy.Getter[int]{Store: s.cfg.Policies, Key: PolicyTargetReplicas}).Get(ctx, "")
	if err != nil {
		return Policy{}, ErrUnavailable
	}
	p := Policy{Target: target, Publish: DefaultPolicy().Publish}
	if !p.Valid() {
		return Policy{}, ErrUnavailable
	}
	return p, nil
}

// applySafetyMarginFloor returns a copy of i with its effective safety margin
// raised to at least floor for evaluation without mutating persisted fields.
func applySafetyMarginFloor(i Instance, floor int64) Instance {
	if !i.IsFallback() && floor > i.SafetyMargin {
		i.SafetyMargin = floor
	}
	return i
}

func applySafetyMarginFloorSlice(in []Instance, floor int64) []Instance {
	if floor <= 0 || len(in) == 0 {
		return in
	}
	out := make([]Instance, len(in))
	for idx, i := range in {
		out[idx] = applySafetyMarginFloor(i, floor)
	}
	return out
}
