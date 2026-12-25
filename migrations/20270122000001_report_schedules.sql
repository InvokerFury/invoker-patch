-- Reports sent by email on a schedule. The worker claims a due schedule,
-- builds the report and sends it through an email channel.

CREATE TABLE report_schedules (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name          TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    kind          TEXT NOT NULL CHECK (kind IN ('vulnerabilities', 'compliance', 'patches', 'inventory')),
    format        TEXT NOT NULL CHECK (format IN ('csv', 'pdf')),
    -- Hosts covered. No ON DELETE action: a report must not silently widen
    -- to every host because its group was deleted.
    group_id      UUID REFERENCES host_groups(id),
    environment   TEXT,
    severity      TEXT CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    -- Only the last days, for vulnerabilities and patches.
    period_days   INTEGER CHECK (period_days BETWEEN 1 AND 366),
    frequency     TEXT NOT NULL CHECK (frequency IN ('daily', 'weekly', 'monthly')),
    -- ISO: 1 = Monday.
    weekday       INTEGER CHECK (weekday BETWEEN 1 AND 7),
    -- Shorter months use their last day.
    month_day     INTEGER CHECK (month_day BETWEEN 1 AND 31),
    hour          INTEGER NOT NULL CHECK (hour BETWEEN 0 AND 23),
    minute        INTEGER NOT NULL CHECK (minute BETWEEN 0 AND 59),
    timezone      TEXT NOT NULL,
    channel_id    UUID NOT NULL REFERENCES notification_channels(id),
    -- Empty: the recipients of the channel.
    recipients    TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(recipients) <= 50),
    next_run_at   TIMESTAMPTZ NOT NULL,
    -- Attempts for the current run; claimed until `locked_until`.
    attempts      INTEGER NOT NULL DEFAULT 0,
    locked_until  TIMESTAMPTZ,
    last_run_at   TIMESTAMPTZ,
    last_status   TEXT CHECK (last_status IN ('sent', 'retrying', 'failed')),
    last_error    TEXT CHECK (length(last_error) <= 1000),
    created_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (frequency <> 'weekly' OR weekday IS NOT NULL),
    CHECK (frequency <> 'monthly' OR month_day IS NOT NULL)
);
CREATE INDEX report_schedules_due ON report_schedules (next_run_at) WHERE enabled;

-- First time after `after` that matches a daily, weekly or monthly schedule
-- in local time of `tz`.
CREATE FUNCTION schedule_next_run(
    frequency TEXT, weekday INTEGER, month_day INTEGER, hour INTEGER, minute INTEGER,
    tz TEXT, after TIMESTAMPTZ
) RETURNS TIMESTAMPTZ LANGUAGE sql STABLE AS $$
    SELECT min(t) FROM (
        SELECT (d + make_time(hour, minute, 0)) AT TIME ZONE tz AS t
        FROM (SELECT (after AT TIME ZONE tz)::date + n AS d FROM generate_series(0, 62) n) days
        WHERE CASE frequency
            WHEN 'daily' THEN TRUE
            WHEN 'weekly' THEN extract(isodow FROM d) = weekday
            ELSE extract(day FROM d) = least(month_day,
                extract(day FROM date_trunc('month', d) + interval '1 month - 1 day'))
        END
    ) candidates WHERE t > after
$$;
