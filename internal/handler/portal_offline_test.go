package handler

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
)

func portalCall(t *testing.T, fn gin.HandlerFunc, method, email, key, activationID, body string) (int, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, "/portal/licenses/x", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	params := gin.Params{{Key: "license_key", Value: key}}
	if activationID != "" {
		params = append(params, gin.Param{Key: "activation_id", Value: activationID})
	}
	c.Params = params
	c.Set("email", email)
	fn(c)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return c.Writer.Status(), out
}

func decodedToken(t *testing.T, data map[string]any) string {
	t.Helper()
	encoded, _ := data["token_base64"].(string)
	raw, _ := data["token"].(string)
	if encoded == "" || raw == "" {
		t.Fatalf("token fields missing: %v", data)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("token_base64 is not standard base64: %v", err)
	}
	if string(decoded) != raw {
		t.Fatalf("decoded token = %q, want %q", decoded, raw)
	}
	return raw
}

func TestPortalManualOfflineActivationAndCheckToken(t *testing.T) {
	f := newAPIFixture(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc := service.NewLicenseService(f.s, priv, slog.Default(), nil, nil)
	h := NewPortalActivationsHandler(f.s, nil, svc)
	lic := f.licA

	status, out := portalCall(t, h.Activate, http.MethodPost, lic.Email, lic.LicenseKey, "",
		`{"identifier":"offline-pc","label":"Offline PC"}`)
	if status != http.StatusOK {
		t.Fatalf("manual activation = %d %v", status, out)
	}
	data := out["data"].(map[string]any)
	if data["status"] != "activated" {
		t.Fatalf("status = %v, want activated", data["status"])
	}
	raw := decodedToken(t, data)
	payload, err := license.Verify(raw, pub)
	if err != nil {
		t.Fatalf("manual activation token: %v", err)
	}
	if payload.Identifier != "offline-pc" || payload.LicenseID != lic.ID {
		t.Fatalf("token payload = %+v", payload)
	}
	act, err := f.s.FindActivation(f.ctx, lic.ID, "offline-pc")
	if err != nil {
		t.Fatalf("manual activation was not stored: %v", err)
	}
	if act.Label != "Offline PC" {
		t.Fatalf("label = %q, want Offline PC", act.Label)
	}

	status, out = portalCall(t, h.CheckToken, http.MethodPost, lic.Email, lic.LicenseKey, act.ID, "")
	if status != http.StatusOK {
		t.Fatalf("check token = %d %v", status, out)
	}
	checkData := out["data"].(map[string]any)
	checkRaw := decodedToken(t, checkData)
	checkPayload, err := license.Verify(checkRaw, pub)
	if err != nil {
		t.Fatalf("check token: %v", err)
	}
	if checkPayload.Identifier != "offline-pc" || checkPayload.LicenseID != lic.ID {
		t.Fatalf("check token payload = %+v", checkPayload)
	}

	// Registering the same identifier again is idempotent and still returns
	// a usable token, just like /license/activate.
	status, out = portalCall(t, h.Activate, http.MethodPost, lic.Email, lic.LicenseKey, "",
		`{"identifier":"offline-pc"}`)
	if status != http.StatusOK {
		t.Fatalf("repeat manual activation = %d %v", status, out)
	}
	repeatData := out["data"].(map[string]any)
	if repeatData["status"] != "already_activated" {
		t.Fatalf("repeat status = %v, want already_activated", repeatData["status"])
	}
	if _, err := license.Verify(decodedToken(t, repeatData), pub); err != nil {
		t.Fatalf("repeat token: %v", err)
	}

	// A member may only check a device their own key registered; the
	// ownership check still applies to offline token endpoints.
	if status, _ := portalCall(t, h.CheckToken, http.MethodPost, "stranger@example.com", lic.LicenseKey, act.ID, ""); status != http.StatusNotFound {
		t.Fatalf("stranger check token = %d, want 404", status)
	}
}

func TestPortalOfflineEndpointsRejectFloatingLicenses(t *testing.T) {
	f := newAPIFixture(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.DB.NewRaw("UPDATE plans SET license_model = 'floating' WHERE id = ?", f.planA.ID).Exec(f.ctx); err != nil {
		t.Fatal(err)
	}
	svc := service.NewLicenseService(f.s, priv, slog.Default(), nil, nil)
	h := NewPortalActivationsHandler(f.s, nil, svc)
	lic := f.licA

	status, out := portalCall(t, h.Activate, http.MethodPost, lic.Email, lic.LicenseKey, "",
		`{"identifier":"floating-pc"}`)
	if status != http.StatusConflict || errCode(out) != "FLOATING_LICENSE" {
		t.Fatalf("floating manual activation = %d %v", status, out)
	}
	if _, err := f.s.FindActivation(f.ctx, lic.ID, "floating-pc"); err == nil {
		t.Fatal("floating manual activation created a device")
	}

	act, err := f.s.FindActivation(f.ctx, lic.ID, "floating-existing")
	if err != nil {
		// No device yet: create one directly to exercise check-token refusal.
		if err := f.s.ActivateForKey(f.ctx, &model.Activation{LicenseID: lic.ID, Identifier: "floating-existing",
			IdentifierType: "device"}, 3, lic.LicenseKey); err != nil {
			t.Fatal(err)
		}
		act, err = f.s.FindActivation(f.ctx, lic.ID, "floating-existing")
		if err != nil {
			t.Fatal(err)
		}
	}
	status, out = portalCall(t, h.CheckToken, http.MethodPost, lic.Email, lic.LicenseKey, act.ID, "")
	if status != http.StatusConflict || errCode(out) != "FLOATING_LICENSE" {
		t.Fatalf("floating check token = %d %v", status, out)
	}
}
