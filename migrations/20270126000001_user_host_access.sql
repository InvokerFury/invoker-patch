-- Users limited to the hosts of some groups. The flag is separate from the
-- list, so deleting a user's last group leaves access to no host, never to
-- every host.

ALTER TABLE users ADD COLUMN restricted_to_groups BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE user_host_groups (
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id    UUID NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
CREATE INDEX user_host_groups_group_idx ON user_host_groups (group_id);
