-- The proxy that the server and the worker use to reach the internet. One row
-- at most; without it HTTPS_PROXY in the environment counts.

CREATE TABLE outbound_proxy (
    id              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    url             TEXT NOT NULL CHECK (char_length(url) <= 300),
    username        TEXT CHECK (char_length(username) BETWEEN 1 AND 200),
    -- Sealed for the context `proxy`; never returned by the API.
    password        TEXT CHECK (username IS NOT NULL OR password IS NULL),
    -- Reached without the proxy: names, addresses and networks.
    direct          TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(direct) <= 100),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
