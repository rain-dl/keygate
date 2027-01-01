ALTER TABLE activations DROP CONSTRAINT IF EXISTS activations_device_type_check;
ALTER TABLE activations DROP COLUMN IF EXISTS device_type;
