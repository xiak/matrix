package authority

import (
	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

func ValidFederationSource(account iamv1.AccountID, id string) bool {
	return iamv1.ValidateID("accountId", string(account)) == nil && iamv1.ValidProviderID(id)
}

// Subjects are opaque and case sensitive. Never trim, fold or match by email.
func ValidExternalSubject(subject string) bool {
	if len(subject) < 1 || len(subject) > 255 {
		return false
	}
	for i := range len(subject) {
		if subject[i] < 33 || subject[i] > 126 {
			return false
		}
	}
	return true
}

func ValidFederationSettings(cmd iamv1.SetFederationRequest) bool {
	if iamv1.ValidateID("requestId", cmd.RequestID) != nil || cmd.ExpectedVersion > 9007199254740991 || cmd.Bindings == nil || len(cmd.Bindings) > 100 || (cmd.Enabled && len(cmd.Bindings) == 0) {
		return false
	}
	subjects, users := map[string]bool{}, map[iamv1.PrincipalID]bool{}
	for _, b := range cmd.Bindings {
		if !ValidExternalSubject(b.Subject) || iamv1.ValidateID("userId", string(b.UserID)) != nil || subjects[b.Subject] || users[b.UserID] {
			return false
		}
		subjects[b.Subject], users[b.UserID] = true, true
	}
	return true
}
