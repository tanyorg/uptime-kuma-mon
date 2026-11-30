// Allow sub-millisecond NTP time offset thresholds (e.g. 0.5 ms for a LAN stratum 1 server)
exports.up = function (knex) {
    return knex.schema.alterTable("monitor", function (table) {
        table.float("ntp_time_offset_threshold").defaultTo(1000).alter();
    });
};

exports.down = function (knex) {
    return knex.schema.alterTable("monitor", function (table) {
        table.integer("ntp_time_offset_threshold").defaultTo(1000).alter();
    });
};
