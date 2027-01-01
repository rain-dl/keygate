package service

import (
	"context"
	"database/sql"
	"errors"

	"github.com/tabloy/keygate/internal/middleware"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

func (s *LicenseService) activateDeviceSeat(ctx context.Context, lic *model.License, in ActivateInput) (*ActivateResult, error) {
	max := s.maxActivations(lic)
	actorType := "sdk"
	if in.Portal {
		actorType = "portal"
	}
	seatID := keySeatID(lic)
	act := &model.Activation{
		LicenseID: lic.ID, Identifier: in.Identifier,
		IdentifierType: in.IdentifierType, Label: in.Label,
		DeviceType: model.DeviceTypeOnlineRenewable,
		IPAddress:  in.IPAddress, SeatID: seatID,
	}
	grace := s.effectiveGraceDays(lic)
	outcome, err := s.store.ActivateDeviceSeatForKey(ctx, act, max, in.LicenseKey, grace, in.Portal)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrKeyRevoked):
			return nil, licenseNotFound()
		case errors.Is(err, store.ErrDeviceHeld):
			return nil, apperr.Conflict("DEVICE_HELD",
				"this device is activated with another key on this license; the license owner can remove it in the portal")
		case errors.Is(err, store.ErrActivationLimitReached):
			middleware.LicenseActivations.WithLabelValues(lic.ProductID, "failed").Inc()
			count, _ := s.store.CountDeviceSeats(ctx, lic.ID)
			go s.NotifyLimitReached(context.WithoutCancel(ctx), lic, seatID, max, count)
			return nil, apperr.WithDetails(
				apperr.Conflict("ACTIVATION_LIMIT", "maximum activations reached"),
				map[string]any{"max": max, "current": count},
			)
		case errors.Is(err, store.ErrDeviceSeatRevoked):
			middleware.LicenseActivations.WithLabelValues(lic.ProductID, "failed").Inc()
			return nil, apperr.New(403, "DEVICE_SEAT_REVOKED", "this device seat has been revoked")
		case errors.Is(err, store.ErrDeviceSeatExpired):
			middleware.LicenseActivations.WithLabelValues(lic.ProductID, "failed").Inc()
			return nil, apperr.New(403, "DEVICE_SEAT_EXPIRED", "this device seat has expired")
		case errors.Is(err, store.ErrDeviceSeatIPLimit):
			middleware.LicenseActivations.WithLabelValues(lic.ProductID, "failed").Inc()
			recordLicenseIPDecision(ctx, s.store, s.logger, store.LicenseIPUsageInput{
				LicenseID: lic.ID, Action: model.IPActionActivate,
				DeviceRef: model.DeviceSeatReference(in.Identifier),
				IPAddress: in.IPAddress, PeerIP: in.PeerIP, RecordEvent: true,
			}, model.IPOutcomeBlocked, "DEVICE_SEAT_IP_LIMIT")
			return nil, apperr.Conflict("DEVICE_SEAT_IP_LIMIT",
				"this IP address already holds a device seat on this license")
		case errors.Is(err, store.ErrDeviceSeatIPUnavailable):
			middleware.LicenseActivations.WithLabelValues(lic.ProductID, "failed").Inc()
			s.logger.Warn("device seat IP policy could not determine client address",
				"license_id", lic.ID)
			return nil, apperr.New(403, "IP_UNAVAILABLE", "client IP address is unavailable")
		case errors.Is(err, store.ErrDeviceSeatInvalidTerm):
			middleware.LicenseActivations.WithLabelValues(lic.ProductID, "failed").Inc()
			return nil, apperr.Conflict("DEVICE_SEAT_NOT_CONFIGURED",
				"this license has no device-seat activation term")
		case errors.Is(err, store.ErrDeviceFingerprintRequired):
			middleware.LicenseActivations.WithLabelValues(lic.ProductID, "failed").Inc()
			return nil, apperr.New(400, "DEVICE_FINGERPRINT_REQUIRED",
				"device-seat licenses require identifier_type=device")
		case errors.Is(err, store.ErrDeviceSeatMissing), errors.Is(err, store.ErrActivationScopeChanged):
			middleware.LicenseActivations.WithLabelValues(lic.ProductID, "failed").Inc()
			return nil, apperr.Conflict("ACTIVATION_SCOPE_CHANGED",
				"license activation settings changed; retry activation")
		default:
			return nil, apperr.Internal(err)
		}
	}

	deadline := model.DeviceSeatEffectiveDeadline(outcome.Seat.ValidUntil, outcome.LicenseValidUntil)
	signedAct := *act
	signedAct.DeviceSeatID = outcome.Seat.ID
	signedAct.DeviceType = outcome.DeviceType
	if signedAct.DeviceType == "" {
		signedAct.DeviceType = model.DeviceTypeOnlineRenewable
	}
	var token string
	if signedAct.IsPermanentOffline() {
		token, _, err = s.signPermanentToken(ctx, lic, &signedAct, in.Nonce, in.LicenseKey)
	} else {
		token, _, err = s.signTokenWithPolicyKey(ctx, lic, in.Identifier, in.Nonce, &deadline, grace, outcome.Seat.ID, in.LicenseKey)
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}

	if !in.Portal {
		recordLicenseIP(ctx, s.store, s.logger, store.LicenseIPUsageInput{
			LicenseID: lic.ID, ActivationID: act.ID, DeviceSeatID: outcome.Seat.ID,
			DeviceRef: model.DeviceSeatReference(in.Identifier),
			Action:    model.IPActionActivate, Outcome: model.IPOutcomeAllowed,
			IPAddress: in.IPAddress, PeerIP: in.PeerIP,
			RecordEvent: outcome.SeatCreated || outcome.IPChanged,
		})
	}

	if outcome.AlreadyActivated {
		if outcome.MovedToMember {
			s.store.Audit(ctx, &model.AuditLog{
				Entity: "license", EntityID: lic.ID, Action: "device_moved_to_member",
				ActorType: actorType, IPAddress: in.IPAddress,
				Changes: map[string]any{
					"device_ref":     model.DeviceSeatReference(in.Identifier),
					"device_seat_id": outcome.Seat.ID,
					"seat_id":        seatID,
				},
			})
		}
		middleware.LicenseActivations.WithLabelValues(lic.ProductID, "already_activated").Inc()
		if signedAct.IsPermanentOffline() {
			return s.permanentResult(lic, &signedAct, "already_activated", token), nil
		}
		return s.licenseResult(lic, "already_activated", token,
			&deadline, lic.EffectiveUpdatesUntil(), outcome.Seat.ID, grace), nil
	}

	deviceRef := model.DeviceSeatReference(in.Identifier)
	changes := map[string]any{
		"device_ref":     deviceRef,
		"device_seat_id": outcome.Seat.ID,
		"seat_no":        outcome.Seat.SeatNo,
		"type":           in.IdentifierType,
		"label":          in.Label,
	}
	if outcome.SeatCreated {
		changes["seat_created"] = true
	}
	s.store.Audit(ctx, &model.AuditLog{
		Entity: "license", EntityID: lic.ID, Action: "activated",
		ActorType: actorType, IPAddress: in.IPAddress, Changes: changes,
	})

	s.logger.Info("license activated",
		"license_id", lic.ID, "device_ref", deviceRef,
		"device_seat_id", outcome.Seat.ID, "seat_no", outcome.Seat.SeatNo,
		"type", in.IdentifierType)
	middleware.LicenseActivations.WithLabelValues(lic.ProductID, "activated").Inc()

	if s.webhook != nil {
		s.webhook.Dispatch(ctx, lic.ProductID, "license.activated", map[string]any{
			"license_id": lic.ID, "identifier": in.Identifier,
			"type": in.IdentifierType, "device_seat_id": outcome.Seat.ID,
			"seat_no": outcome.Seat.SeatNo,
		})
	}

	if signedAct.IsPermanentOffline() {
		return s.permanentResult(lic, &signedAct, "activated", token), nil
	}
	return s.licenseResult(lic, "activated", token,
		&deadline, lic.EffectiveUpdatesUntil(), outcome.Seat.ID, grace), nil
}

func (s *LicenseService) verifyDeviceSeat(ctx context.Context, lic *model.License, in VerifyInput, permanent bool) (*VerifyResult, error) {
	fail := func(outcome string) (*VerifyResult, error) {
		middleware.LicenseVerifications.WithLabelValues(lic.ProductID, outcome).Inc()
		locked := s.recordFailureFor(in.IPAddress, in.Portal)
		if locked != nil {
			return nil, locked
		}
		return nil, licenseNotFound()
	}

	act, err := s.store.FindActivation(ctx, lic.ID, in.Identifier)
	if err == nil && lic.KeySeat != nil && act.SeatID != lic.KeySeat.ID {
		err = sql.ErrNoRows
	}
	if err != nil || act.DeviceSeatID == "" {
		return fail("not_activated")
	}

	grace := s.effectiveGraceDays(lic)
	previousIP := act.LastIP
	seat, licenseUntil, err := s.store.VerifyDeviceSeat(
		ctx, lic.ID, act.ID, act.DeviceSeatID, in.Identifier, in.IPAddress, grace, permanent,
	)
	if err != nil {
		return fail("unusable")
	}

	deadline := model.DeviceSeatEffectiveDeadline(seat.ValidUntil, licenseUntil)
	var token string
	if permanent {
		token, _, err = s.signPermanentToken(ctx, lic, act, in.Nonce, in.LicenseKey)
	} else {
		token, _, err = s.signTokenWithPolicyKey(
			ctx, lic, in.Identifier, in.Nonce, &deadline, grace, seat.ID, in.LicenseKey,
		)
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}

	middleware.LicenseVerifications.WithLabelValues(lic.ProductID, "valid").Inc()
	if !in.Portal {
		recordLicenseIP(ctx, s.store, s.logger, store.LicenseIPUsageInput{
			LicenseID: lic.ID, ActivationID: act.ID, DeviceSeatID: seat.ID,
			DeviceRef: model.DeviceSeatReference(in.Identifier),
			Action:    model.IPActionVerify, Outcome: model.IPOutcomeAllowed,
			IPAddress: in.IPAddress, PeerIP: in.PeerIP,
			RecordEvent: in.IPAddress != "" && previousIP != in.IPAddress,
		})
	}

	if permanent {
		return s.permanentResult(lic, act, lic.Status, token), nil
	}
	return s.licenseResult(lic, lic.Status, token,
		&deadline, lic.EffectiveUpdatesUntil(), seat.ID, grace), nil
}
