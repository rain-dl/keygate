package service

import (
	"context"
	"errors"
	"testing"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func TestDeviceSeatConversionToPermanentOfflineNeverExpires(t *testing.T) {
	s := setupDeviceSeatServiceDB(t)
	defer s.Close()
	ctx := context.Background()
	_, lic := deviceSeatServiceFixture(t, s, ctx, 2)
	svc, privateKey := newDeviceSeatService(t, s)
	pub := license.PublicKey(privateKey)

	first, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "seat-perm", IdentifierType: "device", Portal: true,
	})
	if err != nil {
		t.Fatalf("activate device seat: %v", err)
	}
	if first.DeviceType != model.DeviceTypeOnlineRenewable {
		t.Fatalf("default device_type = %q, want online_renewable", first.DeviceType)
	}
	act, err := s.FindActivation(ctx, lic.ID, "seat-perm")
	if err != nil {
		t.Fatal(err)
	}

	loaded, err := s.FindLicenseByKey(ctx, lic.LicenseKey)
	if err != nil {
		t.Fatalf("load license: %v", err)
	}
	converted, updated, err := svc.ConvertToPermanentOffline(ctx, loaded, act.ID, lic.LicenseKey)
	if err != nil {
		t.Fatalf("convert device seat: %v", err)
	}
	if converted.DeviceType != model.DeviceTypePermanentOffline || converted.ValidUntil != nil || converted.GraceDays != 0 {
		t.Fatalf("converted result = %+v", converted)
	}
	if !updated.IsPermanentOffline() || updated.DeviceSeatID != act.DeviceSeatID || updated.ConvertedAt == nil {
		t.Fatalf("updated activation = %+v", updated)
	}
	payload, err := license.Verify(converted.Token, pub)
	if err != nil {
		t.Fatalf("verify converted token: %v", err)
	}
	if payload.DeviceType != model.DeviceTypePermanentOffline ||
		payload.ExpiresAt != 0 || payload.ValidUntil != 0 || payload.GraceDays != 0 {
		t.Fatalf("converted token payload = %+v", payload)
	}

	// Expire both the license and the device seat; the permanent device
	// still verifies and re-activates with a non-expiring token.
	if _, err := s.DB.NewRaw(
		"UPDATE licenses SET status = 'expired', valid_until = now() - interval '1 day' WHERE id = ?", lic.ID,
	).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.NewRaw(
		"UPDATE device_seats SET valid_until = now() - interval '1 day' WHERE id = ?", act.DeviceSeatID,
	).Exec(ctx); err != nil {
		t.Fatal(err)
	}

	verified, err := svc.Verify(ctx, VerifyInput{
		LicenseKey: lic.LicenseKey, Identifier: "seat-perm", Portal: true,
	})
	if err != nil {
		t.Fatalf("verify permanent device seat after expiry: %v", err)
	}
	if verified.DeviceType != model.DeviceTypePermanentOffline || verified.ValidUntil != nil || verified.GraceDays != 0 {
		t.Fatalf("verified result after expiry = %+v", verified)
	}
	verifyPayload, err := license.Verify(verified.Token, pub)
	if err != nil {
		t.Fatalf("verify token after expiry: %v", err)
	}
	if verifyPayload.DeviceType != model.DeviceTypePermanentOffline ||
		verifyPayload.ExpiresAt != 0 || verifyPayload.ValidUntil != 0 {
		t.Fatalf("token after expiry = %+v", verifyPayload)
	}

	again, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: lic.LicenseKey, Identifier: "seat-perm", IdentifierType: "device", Portal: true,
	})
	if err != nil {
		t.Fatalf("repeat activation after expiry: %v", err)
	}
	if again.Status != "already_activated" || again.DeviceType != model.DeviceTypePermanentOffline {
		t.Fatalf("repeat activation result = %+v", again)
	}
	againPayload, err := license.Verify(again.Token, pub)
	if err != nil {
		t.Fatalf("repeat token after expiry: %v", err)
	}
	if againPayload.DeviceType != model.DeviceTypePermanentOffline || againPayload.ExpiresAt != 0 {
		t.Fatalf("repeat token payload = %+v", againPayload)
	}

	if err := s.DeleteActivation(ctx, act.ID); !errors.Is(err, store.ErrActivationPermanent) {
		t.Fatalf("delete permanent activation = %v, want ErrActivationPermanent", err)
	}
	if _, err := s.FindActivation(ctx, lic.ID, "seat-perm"); err != nil {
		t.Fatalf("permanent activation disappeared: %v", err)
	}
}
