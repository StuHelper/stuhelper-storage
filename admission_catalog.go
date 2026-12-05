package storage

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// ContributionAdmissionSubjectCatalog names private role and group IDs.
// Placement continues to evaluate rules and membership IDs independently.
type ContributionAdmissionSubjectCatalog struct {
	Roles  []ContributionAdmissionNamedSubject `json:"roles"`
	Groups []ContributionAdmissionNamedSubject `json:"groups"`
}

type ContributionAdmissionNamedSubject struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c ContributionAdmissionSubjectCatalog) normalized() (ContributionAdmissionSubjectCatalog, error) {
	roles, err := normalizeAdmissionNames(c.Roles)
	if err != nil {
		return ContributionAdmissionSubjectCatalog{}, err
	}
	groups, err := normalizeAdmissionNames(c.Groups)
	if err != nil {
		return ContributionAdmissionSubjectCatalog{}, err
	}
	return ContributionAdmissionSubjectCatalog{Roles: roles, Groups: groups}, nil
}

func normalizeAdmissionNames(entries []ContributionAdmissionNamedSubject) ([]ContributionAdmissionNamedSubject, error) {
	if entries == nil || len(entries) > 100 {
		return nil, ErrInput
	}
	ids := make(map[string]bool, len(entries))
	names := make(map[string]bool, len(entries))
	out := make([]ContributionAdmissionNamedSubject, 0, len(entries))
	for _, entry := range entries {
		name := strings.TrimSpace(entry.Name)
		if !validID(entry.ID) || ids[entry.ID] || name == "" || names[name] ||
			!utf8.ValidString(entry.Name) || utf8.RuneCountInString(name) > 128 || strings.ContainsFunc(entry.Name, unicode.IsControl) {
			return nil, ErrInput
		}
		ids[entry.ID] = true
		names[name] = true
		out = append(out, ContributionAdmissionNamedSubject{ID: entry.ID, Name: name})
	}
	return out, nil
}
