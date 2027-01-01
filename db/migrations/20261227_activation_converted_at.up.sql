-- When an activation was converted from online-renewable to permanent
-- offline. The portal shows this conversion time instead of the last
-- verification time for permanent-offline devices.
ALTER TABLE activations ADD COLUMN IF NOT EXISTS converted_at TIMESTAMPTZ;
