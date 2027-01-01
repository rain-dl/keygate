package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/model"
)

var (
	// ErrActivationPermanent refuses deletion of a permanent-offline
	// device: its activation is kept for the life of the license.
	ErrActivationPermanent = errors.New("permanent offline device cannot be deleted")
	// ErrActivationAlreadyPermanent refuses converting a device that is
	// already permanent offline; the conversion is one-way.
	ErrActivationAlreadyPermanent = errors.New("device is already permanent offline")
)

// ConvertActivationToPermanentOffline marks one online-renewable
// activation of a license as permanent offline. The row is locked so two
// concurrent conversions agree on which one wins, and the update itself
// is guarded on the old type so the change is strictly one-way.
func (s *Store) ConvertActivationToPermanentOffline(ctx context.Context, licenseID, activationID string) (*model.Activation, error) {
	var out *model.Activation
	err := RunInTx(ctx, s.DB, func(ctx context.Context, tx bun.Tx) error {
		act := new(model.Activation)
		err := tx.NewSelect().Model(act).
			Where("id = ? AND license_id = ?", activationID, licenseID).
			For("UPDATE").
			Scan(ctx)
		if err != nil {
			return err
		}
		if act.DeviceType == model.DeviceTypePermanentOffline {
			return ErrActivationAlreadyPermanent
		}
		res, err := tx.NewUpdate().Model((*model.Activation)(nil)).
			Set("device_type = ?, converted_at = now()", model.DeviceTypePermanentOffline).
			Where("id = ? AND license_id = ? AND device_type <> ?",
				activationID, licenseID, model.DeviceTypePermanentOffline).
			Exec(ctx)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrActivationAlreadyPermanent
		}
		act.DeviceType = model.DeviceTypePermanentOffline
		if err := tx.NewSelect().Model(act).Where("id = ?", activationID).Scan(ctx); err != nil {
			return err
		}
		out = act
		return nil
	})
	return out, err
}

// deleteActivationOne removes an activation unless it is permanent
// offline. It keeps the sql.ErrNoRows contract of the ordinary delete for
// an already-gone row while surfacing ErrActivationPermanent for a row
// that exists but must not be removed.
func (s *Store) deleteActivationOne(ctx context.Context, id string) error {
	res, err := s.DB.NewDelete().Model((*model.Activation)(nil)).
		Where("id = ? AND device_type <> ?", id, model.DeviceTypePermanentOffline).
		Exec(ctx)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var deviceType string
	err = s.DB.NewRaw("SELECT device_type FROM activations WHERE id = ?", id).Scan(ctx, &deviceType)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	if err != nil {
		return err
	}
	if deviceType == model.DeviceTypePermanentOffline {
		return ErrActivationPermanent
	}
	return sql.ErrNoRows
}
