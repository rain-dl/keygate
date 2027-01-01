package handler

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

// PortalActivationsHandler exposes self-service activation management
// to the license owner (the user matching license.email), who manages
// every device, and to any accepted member, who manages the devices
// their own key activated. The "member can also manage activation
// slots" rule matches the use case: a teammate who lost their laptop
// must be able to free their own slot without filing a support ticket.
//
//	GET    /api/v1/portal/licenses/:license_key/activations
//	DELETE /api/v1/portal/licenses/:license_key/activations/:activation_id
//
// The classic UX problem this solves: "I lost my old laptop, all 3
// activation slots are taken, I can't activate the new machine".
// Without self-service, that's a customer-support ticket every time.
type PortalActivationsHandler struct {
	store      *store.Store
	webhook    *service.WebhookService
	licenseSvc *service.LicenseService
}

func NewPortalActivationsHandler(s *store.Store, webhook *service.WebhookService, licenseSvc ...*service.LicenseService) *PortalActivationsHandler {
	h := &PortalActivationsHandler{store: s, webhook: webhook}
	if len(licenseSvc) > 0 {
		h.licenseSvc = licenseSvc[0]
	}
	return h
}

// portalActivationView is the slimmed-down activation row the portal
// shows: every device to the owner, a member's own to them. Hides
// internal fields (license_id) but keeps anything useful for "which
// device am I deleting" decisions.
type portalActivationView struct {
	ID             string     `json:"id"`
	Identifier     string     `json:"identifier"`
	IdentifierType string     `json:"identifier_type"`
	DeviceType     string     `json:"device_type"`
	ConvertedAt    *time.Time `json:"converted_at,omitempty"`
	Label          string     `json:"label,omitempty"`
	IPAddress      string     `json:"ip_address,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	// No omitempty: it does nothing on a struct, and this column has a
	// default of now(), so the field is always present anyway.
	LastVerified time.Time `json:"last_verified"`
	// SeatID and MemberEmail name the member whose key activated the
	// device; both are absent for the owner's key.
	SeatID      string `json:"seat_id,omitempty"`
	MemberEmail string `json:"member_email,omitempty"`
}

func portalActivationViewOf(a *model.Activation) portalActivationView {
	return portalActivationView{
		ID:             a.ID,
		Identifier:     a.Identifier,
		IdentifierType: a.IdentifierType,
		DeviceType:     a.DeviceType,
		ConvertedAt:    a.ConvertedAt,
		Label:          a.Label,
		IPAddress:      a.IPAddress,
		CreatedAt:      a.CreatedAt,
		LastVerified:   a.LastVerified,
		SeatID:         a.SeatID,
		MemberEmail:    a.MemberEmail,
	}
}

// PortalViewerSeat is the seat the signed-in address holds on the
// licence: nil for its owner, who holds no seat row, and for anyone
// without an accepted seat. lic.Seats must be loaded.
func PortalViewerSeat(lic *model.License, email string) *model.Seat {
	if strings.EqualFold(lic.Email, email) {
		return nil
	}
	// The oldest, should seats made before addresses were lower-cased
	// leave two for one person: the seat Store.FindSeatByEmail picks.
	var found *model.Seat
	for _, s := range lic.Seats {
		if s.RemovedAt != nil || s.AcceptedAt == nil || !strings.EqualFold(s.Email, email) {
			continue
		}
		if found == nil || s.CreatedAt.Before(found.CreatedAt) || (s.CreatedAt.Equal(found.CreatedAt) && s.ID < found.ID) {
			found = s
		}
	}
	return found
}

// OwnDevices keeps the devices the member's own key activated.
func OwnDevices(rows []*model.Activation, seatID string) []*model.Activation {
	out := make([]*model.Activation, 0, len(rows))
	for _, a := range rows {
		if a.SeatID == seatID {
			out = append(out, a)
		}
	}
	return out
}

// resolveOwnedLicense loads the license at :license_key and verifies
// the logged-in user owns it (matches license.email) or holds an
// accepted seat on it.
// viewer is their seat, nil for the owner. The response is already
// written when ok is false.
func (h *PortalActivationsHandler) resolveOwnedLicense(c *gin.Context) (lic *model.License, viewer *model.Seat, ok bool) {
	keyRaw := strings.TrimSpace(c.Param("license_key"))
	if keyRaw == "" {
		response.BadRequest(c, "license_key is required in the URL path")
		return nil, nil, false
	}

	emailVal, _ := c.Get("email")
	emailStr, _ := emailVal.(string)
	if emailStr == "" {
		response.Unauthorized(c, "unauthorized")
		return nil, nil, false
	}

	lic, err := h.store.FindLicenseByKey(c.Request.Context(), keyRaw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		response.Internal(c, err)
		return nil, nil, false
	}
	if err != nil {
		// Don't differentiate "no such license" from "you don't own it"
		// — both 404. Stops portal from being a license-key existence
		// oracle for an authenticated but malicious user.
		response.NotFound(c, "license not found")
		return nil, nil, false
	}

	if strings.EqualFold(lic.Email, emailStr) {
		return lic, nil, true
	}
	// An ACCEPTED member can also manage their own activations on
	// the license. Pending invites confer no authority — possessing
	// an unclaimed invite token shouldn't let an OTP-logged-in user
	// burn through activation slots before going through accept.
	seat, err := h.store.FindSeatByEmail(c.Request.Context(), lic.ID, emailStr)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		response.Internal(c, err)
		return nil, nil, false
	}
	if err == nil && seat.AcceptedAt != nil {
		return lic, seat, true
	}
	response.NotFound(c, "license not found")
	return nil, nil, false
}

// visibleDevices is the licence's devices the viewer sees, and may
// remove: every one for the owner (viewer nil), the devices their own
// key activated for a member.
func (h *PortalActivationsHandler) visibleDevices(c *gin.Context, lic *model.License, viewer *model.Seat) ([]*model.Activation, error) {
	rows, err := h.store.ListActivations(c.Request.Context(), lic.ID)
	if err != nil || viewer == nil {
		return rows, err
	}
	return OwnDevices(rows, viewer.ID), nil
}

// POST /api/v1/portal/licenses/:license_key/activations
//
// Registers a device from the customer portal so a machine that is
// offline can still be activated. The registration runs through the same
// license service as POST /api/v1/license/activate (limits, device seats,
// webhooks and audit all apply); the resulting signed token is returned
// both as the ordinary token and base64-encoded for transfer to the
// offline client. Only standard licensing plans are supported.
func (h *PortalActivationsHandler) Activate(c *gin.Context) {
	if h.licenseSvc == nil {
		response.Internal(c, errors.New("license service unavailable"))
		return
	}
	lic, _, ok := h.resolveOwnedLicense(c)
	if !ok {
		return
	}
	if lic.Plan != nil && lic.Plan.LicenseModel != "" && lic.Plan.LicenseModel != "standard" {
		response.Err(c, 409, "FLOATING_LICENSE",
			"this license is floating: check out a seat with /license/floating/checkout instead")
		return
	}
	var req struct {
		Identifier     string `json:"identifier" binding:"required"`
		IdentifierType string `json:"identifier_type"`
		Label          string `json:"label"`
		Nonce          string `json:"nonce"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "identifier is required")
		return
	}
	var valid bool
	if req.Identifier, valid = cleanIdentifier(c, req.Identifier); !valid {
		return
	}
	if req.Nonce, valid = cleanNonce(c, req.Nonce); !valid {
		return
	}
	switch req.IdentifierType {
	case "", "device", "user":
	default:
		response.BadRequest(c, "identifier_type must be device or user")
		return
	}
	req.Label = strings.TrimSpace(req.Label)
	if utf8.RuneCountInString(req.Label) > maxLabelLen {
		response.BadRequest(c, "label too long (max 256 characters)")
		return
	}

	result, err := h.licenseSvc.Activate(c.Request.Context(), service.ActivateInput{
		LicenseKey:     strings.TrimSpace(c.Param("license_key")),
		Identifier:     req.Identifier,
		IdentifierType: req.IdentifierType,
		Label:          req.Label,
		Nonce:          req.Nonce,
		Portal:         true,
	})
	if err != nil {
		writeAppErr(c, err)
		return
	}
	response.OK(c, struct {
		*service.ActivateResult
		TokenBase64 string `json:"token_base64"`
	}{
		ActivateResult: result,
		TokenBase64:    base64.StdEncoding.EncodeToString([]byte(result.Token)),
	})
}

// POST /api/v1/portal/licenses/:license_key/activations/:activation_id/check-token
//
// Issues a fresh verification token for an already-registered device,
// for offline renewal. The token is the same one POST /api/v1/license/verify
// would return for that device, with a base64-encoded copy alongside it.
func (h *PortalActivationsHandler) CheckToken(c *gin.Context) {
	if h.licenseSvc == nil {
		response.Internal(c, errors.New("license service unavailable"))
		return
	}
	lic, viewer, ok := h.resolveOwnedLicense(c)
	if !ok {
		return
	}
	activationID := strings.TrimSpace(c.Param("activation_id"))
	if activationID == "" {
		response.BadRequest(c, "activation_id is required")
		return
	}
	rows, err := h.visibleDevices(c, lic, viewer)
	if err != nil {
		response.Internal(c, err)
		return
	}
	var act *model.Activation
	for _, a := range rows {
		if a.ID == activationID {
			act = a
			break
		}
	}
	if act == nil {
		response.NotFound(c, "activation not found")
		return
	}
	result, err := h.licenseSvc.Verify(c.Request.Context(), service.VerifyInput{
		LicenseKey: strings.TrimSpace(c.Param("license_key")),
		Identifier: act.Identifier,
		Portal:     true,
	})
	if err != nil {
		writeAppErr(c, err)
		return
	}
	response.OK(c, struct {
		*service.VerifyResult
		TokenBase64 string `json:"token_base64"`
	}{
		VerifyResult: result,
		TokenBase64:  base64.StdEncoding.EncodeToString([]byte(result.Token)),
	})
}

// POST /api/v1/portal/licenses/:license_key/activations/:activation_id/convert-permanent
//
// Converts one online-renewable device to permanent offline. The call
// is irreversible and is re-authenticated with the signed-in user's
// account password before any change is made. A permanent-offline
// device never expires and can no longer be deleted or converted back.
func (h *PortalActivationsHandler) ConvertPermanent(c *gin.Context) {
	if h.licenseSvc == nil {
		response.Internal(c, errors.New("license service unavailable"))
		return
	}
	lic, viewer, ok := h.resolveOwnedLicense(c)
	if !ok {
		return
	}
	if lic.Plan != nil && lic.Plan.LicenseModel == "floating" {
		response.Err(c, 409, "FLOATING_LICENSE",
			"this license is floating: check out a seat with /license/floating/checkout instead")
		return
	}
	activationID := strings.TrimSpace(c.Param("activation_id"))
	if activationID == "" {
		response.BadRequest(c, "activation_id is required")
		return
	}
	rows, err := h.visibleDevices(c, lic, viewer)
	if err != nil {
		response.Internal(c, err)
		return
	}
	var act *model.Activation
	for _, a := range rows {
		if a.ID == activationID {
			act = a
			break
		}
	}
	if act == nil {
		response.NotFound(c, "activation not found")
		return
	}
	if act.IsPermanentOffline() {
		response.Err(c, 409, "ALREADY_PERMANENT_OFFLINE",
			"this device is already permanent offline")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Password == "" {
		response.BadRequest(c, "password is required")
		return
	}
	uidVal, _ := c.Get("user_id")
	userID, _ := uidVal.(string)
	if userID == "" {
		response.Unauthorized(c, "unauthorized")
		return
	}
	user, err := h.store.FindUserByID(c.Request.Context(), userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			response.Unauthorized(c, "unauthorized")
			return
		}
		response.Internal(c, err)
		return
	}
	if user.PasswordHash == "" {
		response.Err(c, 403, "PASSWORD_NOT_SET",
			"set a password in account settings before converting a device to permanent offline")
		return
	}
	if !service.VerifyPassword(user.PasswordHash, req.Password) {
		response.Err(c, 403, "INVALID_PASSWORD", "password is incorrect")
		return
	}

	key := strings.TrimSpace(c.Param("license_key"))
	result, updated, err := h.licenseSvc.ConvertToPermanentOffline(c.Request.Context(), lic, activationID, key)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrActivationAlreadyPermanent):
			response.Err(c, 409, "ALREADY_PERMANENT_OFFLINE",
				"this device is already permanent offline")
		case errors.Is(err, sql.ErrNoRows):
			response.NotFound(c, "activation not found")
		default:
			writeAppErr(c, err)
		}
		return
	}
	_ = h.store.FillMemberEmails(c.Request.Context(), []*model.Activation{updated})
	h.store.Audit(c.Request.Context(), &model.AuditLog{
		Entity: "activation", EntityID: activationID, Action: "converted_permanent_offline",
		ActorType: "portal", ActorID: emailFromContext(c), IPAddress: c.ClientIP(), ProductID: lic.ProductID,
		Changes: map[string]any{
			"license_id": lic.ID, "identifier": updated.Identifier,
			"device_type": model.DeviceTypePermanentOffline,
		},
	})
	response.OK(c, struct {
		*service.LicenseResult
		Activation  portalActivationView `json:"activation"`
		TokenBase64 string               `json:"token_base64"`
	}{
		LicenseResult: result,
		Activation:    portalActivationViewOf(updated),
		TokenBase64:   base64.StdEncoding.EncodeToString([]byte(result.Token)),
	})
}

// GET /api/v1/portal/licenses/:license_key/activations
func (h *PortalActivationsHandler) List(c *gin.Context) {
	lic, viewer, ok := h.resolveOwnedLicense(c)
	if !ok {
		return
	}
	rows, err := h.visibleDevices(c, lic, viewer)
	if err != nil {
		response.Internal(c, err)
		return
	}
	if err := h.store.FillMemberEmails(c.Request.Context(), rows); err != nil {
		response.Internal(c, err)
		return
	}
	out := make([]portalActivationView, 0, len(rows))
	for _, a := range rows {
		if a.DeviceType == "" {
			a.DeviceType = model.DeviceTypeOnlineRenewable
		}
		out = append(out, portalActivationViewOf(a))
	}
	response.OK(c, gin.H{"activations": response.Array(out), "max": maxActivationsForLicense(lic)})
}

// DELETE /api/v1/portal/licenses/:license_key/activations/:activation_id
func (h *PortalActivationsHandler) Delete(c *gin.Context) {
	lic, viewer, ok := h.resolveOwnedLicense(c)
	if !ok {
		return
	}
	activationID := strings.TrimSpace(c.Param("activation_id"))
	if activationID == "" {
		response.BadRequest(c, "activation_id is required")
		return
	}

	// Verify the activation actually belongs to THIS license, and is
	// one the viewer sees: a member removes only their own devices.
	// Without this check the URL pattern would let any portal user
	// delete any activation if they knew its UUID.
	rows, err := h.visibleDevices(c, lic, viewer)
	if err != nil {
		response.Internal(c, err)
		return
	}
	var removed *model.Activation
	for _, a := range rows {
		if a.ID == activationID {
			removed = a
			break
		}
	}
	if removed == nil {
		response.NotFound(c, "activation not found")
		return
	}
	if removed.IsPermanentOffline() {
		response.Err(c, 409, "PERMANENT_OFFLINE_UNDELETABLE",
			"permanent offline devices cannot be deleted")
		return
	}

	if err := h.store.DeleteActivationByID(c.Request.Context(), activationID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Race: activation was already gone. Treat as success.
			response.OK(c, gin.H{"status": "deleted"})
			return
		}
		if errors.Is(err, store.ErrActivationPermanent) {
			response.Err(c, 409, "PERMANENT_OFFLINE_UNDELETABLE",
				"permanent offline devices cannot be deleted")
			return
		}
		response.Internal(c, err)
		return
	}

	h.store.Audit(c.Request.Context(), &model.AuditLog{
		Entity: "activation", EntityID: activationID, Action: "deleted",
		ActorType: "portal", ActorID: emailFromContext(c), IPAddress: c.ClientIP(), ProductID: lic.ProductID,
		Changes: map[string]any{"license_id": lic.ID, "via": "self_service"},
	})
	if h.webhook != nil {
		h.webhook.Dispatch(c.Request.Context(), lic.ProductID, "license.deactivated", map[string]any{
			"license_id": lic.ID, "identifier": removed.Identifier,
		})
	}
	response.OK(c, gin.H{"status": "deleted"})
}

// maxActivationsForLicense returns the activation cap for a license
// (the plan's max_activations, per seat on a plan sold that way). Used
// for UI hints like "2 / 3 devices in use"; 0 when there is no plan to
// say.
func maxActivationsForLicense(lic *model.License) int {
	if lic.Plan == nil {
		return 0
	}
	_, activations := lic.Limits()
	return activations
}

func emailFromContext(c *gin.Context) string {
	v, _ := c.Get("email")
	s, _ := v.(string)
	return s
}
