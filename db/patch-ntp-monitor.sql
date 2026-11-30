-- You should not modify if this have pushed to Github, unless it does serious wrong with the db.
-- Optional per-monitor limits for the NTP monitor type (NULL disables the check)
BEGIN TRANSACTION;

ALTER TABLE monitor
    ADD ntp_expected_stratum INTEGER default null;

ALTER TABLE monitor
    ADD ntp_max_stratum INTEGER default null;

ALTER TABLE monitor
    ADD ntp_max_offset DOUBLE default null;

COMMIT;
