-- Per-activation device type. Existing and newly activated devices keep
-- the current online-renewable behaviour (online verification, grace and
-- expiry); permanent-offline is an optional, explicitly chosen type for
-- machines that must keep working without a network after activation.
ALTER TABLE activations ADD COLUMN IF NOT EXISTS device_type TEXT NOT NULL DEFAULT 'online_renewable';
ALTER TABLE activations DROP CONSTRAINT IF EXISTS activations_device_type_check;
ALTER TABLE activations ADD CONSTRAINT activations_device_type_check
    CHECK (device_type IN ('online_renewable', 'permanent_offline'));
