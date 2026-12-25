-- The organization's own name and logo, shown next to the product name in
-- the dashboard, on the login page and in PDF reports. One row at most.

CREATE TABLE branding (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    organization    TEXT CHECK (char_length(organization) BETWEEN 1 AND 60),
    -- Decoded and written again by the server, never the uploaded file.
    logo_png        BYTEA CHECK (octet_length(logo_png) <= 1048576),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
