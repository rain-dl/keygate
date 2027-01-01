package handler

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

func portalConvertCall(t *testing.T, fn gin.HandlerFunc, method, email, userID, key, activationID, body string) (int, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, "/portal/licenses/x/activations/y/convert-permanent", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Params = gin.Params{
		{Key: "license_key", Value: key},
		{Key: "activation_id", Value: activationID},
	}
	c.Set("email", email)
	c.Set("user_id", userID)
	fn(c)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return c.Writer.Status(), out
}

func TestPortalDeviceTypeConversionIsPermanentAndGuarded(t *testing.T) {
	f := newAPIFixture(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc := service.NewLicenseService(f.s, priv, slog.Default(), nil, nil)
	h := NewPortalActivationsHandler(f.s, nil, svc)
	lic := f.licA

	// A portal user matching the licence owner, initially without a password.
	user := &model.User{Email: lic.Email, Name: "Owner"}
	if err := f.s.UpsertUser(f.ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	user, err = f.s.FindUserByEmail(f.ctx, lic.Email)
	if err != nil {
		t.Fatalf("find user: %v", err)
	}

	// Default activation is online-renewable and its token expires.
	status, out := portalCall(t, h.Activate, http.MethodPost, lic.Email, lic.LicenseKey, "",
		`{"identifier":"online-pc","label":"Online PC"}`)
	if status != http.StatusOK {
		t.Fatalf("register online device = %d %v", status, out)
	}
	onlineData := out["data"].(map[string]any)
	if onlineData["device_type"] != model.DeviceTypeOnlineRenewable {
		t.Fatalf("default device_type = %v, want online_renewable", onlineData["device_type"])
	}
	onlinePayload, err := license.Verify(decodedToken(t, onlineData), pub)
	if err != nil {
		t.Fatalf("online token: %v", err)
	}
	if onlinePayload.DeviceType != "" || onlinePayload.ExpiresAt <= 0 {
		t.Fatalf("online token payload = %+v", onlinePayload)
	}
	onlineAct, err := f.s.FindActivation(f.ctx, lic.ID, "online-pc")
	if err != nil {
		t.Fatal(err)
	}
	if onlineAct.DeviceType != model.DeviceTypeOnlineRenewable {
		t.Fatalf("stored default device_type = %q", onlineAct.DeviceType)
	}

	status, out = portalCall(t, h.Activate, http.MethodPost, lic.Email, lic.LicenseKey, "",
		`{"identifier":"perm-pc","label":"Permanent PC"}`)
	if status != http.StatusOK {
		t.Fatalf("register permanent candidate = %d %v", status, out)
	}
	act, err := f.s.FindActivation(f.ctx, lic.ID, "perm-pc")
	if err != nil {
		t.Fatal(err)
	}

	// Password is required and must match the signed-in account.
	status, out = portalConvertCall(t, h.ConvertPermanent, http.MethodPost, lic.Email, user.ID, lic.LicenseKey, act.ID,
		`{"password":"anything"}`)
	if status != http.StatusForbidden || errCode(out) != "PASSWORD_NOT_SET" {
		t.Fatalf("passwordless conversion = %d %v, want 403 PASSWORD_NOT_SET", status, out)
	}
	hash, err := service.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.UpdateUserPasswordAndRevokeSessions(f.ctx, user.ID, hash); err != nil {
		t.Fatal(err)
	}
	status, out = portalConvertCall(t, h.ConvertPermanent, http.MethodPost, lic.Email, user.ID, lic.LicenseKey, act.ID,
		`{"password":"wrong password"}`)
	if status != http.StatusForbidden || errCode(out) != "INVALID_PASSWORD" {
		t.Fatalf("wrong password conversion = %d %v, want 403 INVALID_PASSWORD", status, out)
	}
	if got, _ := f.s.FindActivation(f.ctx, lic.ID, "perm-pc"); got.DeviceType != model.DeviceTypeOnlineRenewable {
		t.Fatalf("failed conversion changed device_type to %q", got.DeviceType)
	}

	status, out = portalConvertCall(t, h.ConvertPermanent, http.MethodPost, lic.Email, user.ID, lic.LicenseKey, act.ID,
		`{"password":"correct horse battery staple"}`)
	if status != http.StatusOK {
		t.Fatalf("conversion = %d %v", status, out)
	}
	data := out["data"].(map[string]any)
	if data["status"] != "converted" || data["device_type"] != model.DeviceTypePermanentOffline {
		t.Fatalf("conversion data = %v", data)
	}
	if _, ok := data["valid_until"]; ok {
		t.Fatalf("permanent conversion returned valid_until: %v", data["valid_until"])
	}
	if actView, _ := data["activation"].(map[string]any); actView["device_type"] != model.DeviceTypePermanentOffline ||
		actView["converted_at"] == nil {
		t.Fatalf("conversion activation = %v", data["activation"])
	}
	payload, err := license.Verify(decodedToken(t, data), pub)
	if err != nil {
		t.Fatalf("permanent token: %v", err)
	}
	if payload.DeviceType != model.DeviceTypePermanentOffline ||
		payload.ExpiresAt != 0 || payload.ValidUntil != 0 || payload.GraceDays != 0 {
		t.Fatalf("permanent token payload = %+v", payload)
	}
	if payload.Identifier != "perm-pc" || payload.LicenseID != lic.ID {
		t.Fatalf("permanent token identity = %+v", payload)
	}
	converted, err := f.s.FindActivation(f.ctx, lic.ID, "perm-pc")
	if err != nil || converted.DeviceType != model.DeviceTypePermanentOffline || converted.ConvertedAt == nil {
		t.Fatalf("stored converted activation = %+v, err %v", converted, err)
	}

	// The list carries the type so the portal can distinguish devices.
	status, out = portalCall(t, h.List, http.MethodGet, lic.Email, lic.LicenseKey, "", "")
	if status != http.StatusOK {
		t.Fatalf("list activations = %d %v", status, out)
	}
	foundPermanent := false
	for _, raw := range out["data"].(map[string]any)["activations"].([]any) {
		row := raw.(map[string]any)
		if row["id"] == act.ID {
			foundPermanent = row["device_type"] == model.DeviceTypePermanentOffline && row["converted_at"] != nil
		}
	}
	if !foundPermanent {
		t.Fatalf("list did not report permanent device: %v", out)
	}

	// Irreversible: converting again is refused.
	status, out = portalConvertCall(t, h.ConvertPermanent, http.MethodPost, lic.Email, user.ID, lic.LicenseKey, act.ID,
		`{"password":"correct horse battery staple"}`)
	if status != http.StatusConflict || errCode(out) != "ALREADY_PERMANENT_OFFLINE" {
		t.Fatalf("repeat conversion = %d %v, want 409 ALREADY_PERMANENT_OFFLINE", status, out)
	}

	// Cannot be deleted from the portal, the admin API or the SDK.
	status, out = portalCall(t, h.Delete, http.MethodDelete, lic.Email, lic.LicenseKey, act.ID, "")
	if status != http.StatusConflict || errCode(out) != "PERMANENT_OFFLINE_UNDELETABLE" {
		t.Fatalf("portal delete permanent = %d %v, want 409 PERMANENT_OFFLINE_UNDELETABLE", status, out)
	}
	adminH := &AdminHandler{Store: f.s}
	status, out = f.call(adminH.DeleteActivation, http.MethodDelete, "/admin/activations/"+act.ID, "", nil,
		gin.Param{Key: "id", Value: act.ID})
	if status != http.StatusConflict || errCode(out) != "PERMANENT_OFFLINE_UNDELETABLE" {
		t.Fatalf("admin delete permanent = %d %v, want 409 PERMANENT_OFFLINE_UNDELETABLE", status, out)
	}
	err = svc.Deactivate(f.ctx, service.DeactivateInput{LicenseKey: lic.LicenseKey, Identifier: "perm-pc"})
	var appErr *apperr.AppError
	if !errors.As(err, &appErr) || appErr.Code != "PERMANENT_OFFLINE_UNDELETABLE" {
		t.Fatalf("SDK deactivate permanent = %v, want PERMANENT_OFFLINE_UNDELETABLE", err)
	}
	licenseH := NewLicenseHandler(svc)
	status, out = f.call(licenseH.Deactivate, http.MethodPost, "/api/v1/license/deactivate",
		`{"license_key":"`+lic.LicenseKey+`","identifier":"perm-pc"}`, nil)
	if status != http.StatusConflict || errCode(out) != "PERMANENT_OFFLINE_UNDELETABLE" {
		t.Fatalf("HTTP deactivate permanent = %d %v, want 409 PERMANENT_OFFLINE_UNDELETABLE", status, out)
	}
	if _, err := f.s.FindActivation(f.ctx, lic.ID, "perm-pc"); err != nil {
		t.Fatalf("permanent activation disappeared: %v", err)
	}

	// An online-renewable device is still deletable.
	status, out = portalCall(t, h.Delete, http.MethodDelete, lic.Email, lic.LicenseKey, onlineAct.ID, "")
	if status != http.StatusOK {
		t.Fatalf("delete online device = %d %v", status, out)
	}

	// A permanent token stays available even after the license lapses, and
	// already-activated permanent devices still verify without a network term.
	if _, err := f.s.DB.NewRaw(
		"UPDATE licenses SET status = 'expired', valid_until = now() - interval '1 day' WHERE id = ?", lic.ID,
	).Exec(f.ctx); err != nil {
		t.Fatal(err)
	}
	status, out = portalCall(t, h.CheckToken, http.MethodPost, lic.Email, lic.LicenseKey, act.ID, "")
	if status != http.StatusOK {
		t.Fatalf("check token after expiry = %d %v", status, out)
	}
	checkPayload, err := license.Verify(decodedToken(t, out["data"].(map[string]any)), pub)
	if err != nil {
		t.Fatalf("check token after expiry: %v", err)
	}
	if checkPayload.DeviceType != model.DeviceTypePermanentOffline ||
		checkPayload.ExpiresAt != 0 || checkPayload.ValidUntil != 0 {
		t.Fatalf("check token payload after expiry = %+v", checkPayload)
	}
	status, out = portalCall(t, h.Activate, http.MethodPost, lic.Email, lic.LicenseKey, "",
		`{"identifier":"perm-pc"}`)
	if status != http.StatusOK {
		t.Fatalf("repeat activation after expiry = %d %v", status, out)
	}
	repeatData := out["data"].(map[string]any)
	if repeatData["status"] != "already_activated" || repeatData["device_type"] != model.DeviceTypePermanentOffline {
		t.Fatalf("repeat activation after expiry data = %v", repeatData)
	}
	if _, err := license.Verify(decodedToken(t, repeatData), pub); err != nil {
		t.Fatalf("repeat token after expiry: %v", err)
	}
	verified, err := svc.Verify(f.ctx, service.VerifyInput{LicenseKey: lic.LicenseKey, Identifier: "perm-pc"})
	if err != nil {
		t.Fatalf("SDK verify permanent after expiry: %v", err)
	}
	if verified.DeviceType != model.DeviceTypePermanentOffline || verified.ValidUntil != nil || verified.GraceDays != 0 {
		t.Fatalf("SDK verify result after expiry = %+v", verified)
	}

	// A license holding a permanent-offline device is protected from
	// permanent license cleanup, since its cascade would delete the device.
	_, err = f.s.DeleteLicense(f.ctx, lic.ID, store.LicenseDeletionMeta{ActorType: "admin"})
	var notDeletable *store.LicenseNotDeletableError
	if !errors.As(err, &notDeletable) || notDeletable.Reason != model.LicenseCleanupReasonPermanentOffline {
		t.Fatalf("delete license with permanent device = %v, want permanent_offline_device", err)
	}
}
