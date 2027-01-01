package service

import (
	"context"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/pkg/apperr"
)

// ConvertToPermanentOffline makes one activation permanent offline and
// returns a freshly signed non-expiring token for it. The conversion is
// one-way and guarded in the store; the presented license key is kept in
// the token exactly as verify and check-token keep it.
func (s *LicenseService) ConvertToPermanentOffline(ctx context.Context, lic *model.License, activationID, presentedKey string) (*LicenseResult, *model.Activation, error) {
	if err := requireProductCapability(lic.Product, model.CapActivations, "device activation"); err != nil {
		return nil, nil, err
	}
	if err := refuseFloating(lic); err != nil {
		return nil, nil, err
	}
	act, err := s.store.ConvertActivationToPermanentOffline(ctx, lic.ID, activationID)
	if err != nil {
		return nil, nil, err
	}
	token, _, err := s.signPermanentToken(ctx, lic, act, "", presentedKey)
	if err != nil {
		return nil, nil, apperr.Internal(err)
	}
	return s.permanentResult(lic, act, "converted", token), act, nil
}
