package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"

	storage "github.com/StuHelper/stuhelper-storage"
	"github.com/StuHelper/stuhelper-storage/sdk"
)

func includeAdmissionCatalog(r *http.Request) (bool, error) {
	includes, present := r.URL.Query()["include"]
	if !present {
		return false, nil
	}
	if len(includes) != 1 || includes[0] != "subject_catalog" {
		return false, storage.ErrInput
	}
	return true, nil
}

func admissionPolicyResponse(policy storage.ContributionAdmissionPolicy, include bool) storage.ContributionAdmissionPolicy {
	if !include {
		policy.SubjectCatalog = nil
	} else if policy.SubjectCatalog == nil {
		policy.SubjectCatalog = &storage.ContributionAdmissionSubjectCatalog{
			Roles:  []storage.ContributionAdmissionNamedSubject{},
			Groups: []storage.ContributionAdmissionNamedSubject{},
		}
	}
	return policy
}

func (h *handler) admissionPolicy(_ http.ResponseWriter, r *http.Request, p storage.Principal) (any, error) {
	include, err := includeAdmissionCatalog(r)
	if err != nil {
		return nil, err
	}
	policy, err := h.s.ContributionAdmissionPolicy(r.Context(), p)
	if err != nil {
		return nil, err
	}
	return admissionPolicyResponse(policy, include), nil
}

type admissionPolicyRequest struct {
	sdk.ContributionAdmissionPolicy
	// Keep absent distinct from JSON null. The latter is not a catalog.
	Catalog json.RawMessage `json:"subject_catalog"`
}

func (h *handler) replaceAdmissionPolicy(_ http.ResponseWriter, r *http.Request, p storage.Principal) (any, error) {
	include, err := includeAdmissionCatalog(r)
	if err != nil {
		return nil, err
	}
	value, err := decode[admissionPolicyRequest](r)
	if err != nil {
		return nil, err
	}
	if value.Catalog != nil {
		decoder := json.NewDecoder(bytes.NewReader(value.Catalog))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&value.SubjectCatalog); err != nil || value.SubjectCatalog == nil {
			return nil, storage.ErrInput
		}
	}
	policy, err := convert[sdk.ContributionAdmissionPolicy, storage.ContributionAdmissionPolicy](value.ContributionAdmissionPolicy)
	if err != nil {
		return nil, err
	}
	policy, err = h.s.ReplaceContributionAdmissionPolicy(r.Context(), p, r.Header.Get("Idempotency-Key"), policy)
	if err != nil {
		return nil, err
	}
	return admissionPolicyResponse(policy, include), nil
}
