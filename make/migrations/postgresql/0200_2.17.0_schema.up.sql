ALTER TABLE scanner_registration
    ADD COLUMN trivy_arguments TEXT NOT NULL DEFAULT '';
