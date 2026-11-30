const { MonitorType } = require("./monitor-type");
const { UP } = require("../../src/util");
const dgram = require("dgram");
const dns = require("dns");
const crypto = require("crypto");

const NTP_PACKET_SIZE = 48;
const NTP_DEFAULT_PORT = 123;
const NTP_DEFAULT_TIMEOUT_SECOND = 10;

// Seconds between the NTP prime epoch (1900-01-01) and the Unix epoch (1970-01-01)
const NTP_UNIX_OFFSET_SECOND = 2208988800n;
const TWO_POW_32 = 2 ** 32;
const TWO_POW_64 = 1n << 64n;

// RFC 5905 MAXDIST: a server whose root distance exceeds this is unfit for synchronisation
const MAX_ROOT_DISTANCE_SECOND = 1;
const MAX_STRATUM = 16;

const MODE_CLIENT = 3;
const MODE_SERVER = 4;
const LI_ALARM = 3;

/**
 * Get the current wall-clock time with sub-millisecond resolution
 * @returns {number} Milliseconds since the Unix epoch
 */
function nowMs() {
    return performance.timeOrigin + performance.now();
}

/**
 * Convert a Unix time to a 64-bit NTP timestamp (RFC 5905 section 6)
 * The era is dropped (modulo 2^64), which is fine because only differences are used.
 * @param {number} ms Milliseconds since the Unix epoch
 * @returns {bigint} NTP timestamp as an unsigned 32.32 fixed-point value
 */
function msToNtpTimestamp(ms) {
    const us = BigInt(Math.round(ms * 1000)) + NTP_UNIX_OFFSET_SECOND * 1000000n;
    return ((us << 32n) / 1000000n) % TWO_POW_64;
}

/**
 * Signed difference a - b of two NTP timestamps in milliseconds
 * Wraps modulo 2^64 so that the result is correct across era boundaries (e.g. 2036)
 * as long as the two timestamps are less than 68 years apart.
 * @param {bigint} a NTP timestamp
 * @param {bigint} b NTP timestamp
 * @returns {bigint} Signed 32.32 fixed-point difference
 */
function ntpDiff(a, b) {
    return BigInt.asIntN(64, a - b);
}

/**
 * Convert a signed 32.32 fixed-point value to milliseconds
 * @param {bigint} fixed Fixed-point value
 * @returns {number} Milliseconds
 */
function fixedToMs(fixed) {
    return Number(fixed) / TWO_POW_32 * 1000;
}

/**
 * Build an NTPv4 client request (RFC 5905 section 7.3)
 * The transmit timestamp carries a random nonce instead of the local clock;
 * the server echoes it back in the origin timestamp.
 * @param {Buffer} nonce 8 random bytes
 * @returns {Buffer} 48-byte request packet
 */
function buildRequest(nonce) {
    const buf = Buffer.alloc(NTP_PACKET_SIZE);
    // LI = 0, VN = 4, Mode = 3 (client)
    buf[0] = (0 << 6) | (4 << 3) | MODE_CLIENT;
    nonce.copy(buf, 40);
    return buf;
}

/**
 * Check whether a datagram is a reply to our request
 * Packets that fail this check are bogus (RFC 5905 section 8) and are discarded.
 * @param {Buffer} buf Received datagram
 * @param {Buffer} nonce Nonce sent in the request
 * @returns {boolean} True if the origin timestamp matches the nonce
 */
function isReplyTo(buf, nonce) {
    return buf.length >= NTP_PACKET_SIZE && buf.subarray(24, 32).equals(nonce);
}

/**
 * Format the reference ID (RFC 5905 section 7.3)
 * @param {Buffer} buf Response packet
 * @param {number} stratum Stratum of the response
 * @returns {string} Kiss code / reference clock name, IPv4 address or hex value
 */
function formatRefId(buf, stratum) {
    const raw = buf.subarray(12, 16);
    if (stratum <= 1) {
        return raw.toString("latin1").replace(/\0+$/, "").replace(/[^\x20-\x7e]/g, "?");
    }
    // For IPv6 upstreams the refid is the first 32 bits of the MD5 hash of the address;
    // it cannot be told apart from an IPv4 address, so show it as a dotted quad as ntpq does.
    return Array.from(raw).join(".");
}

/**
 * Parse and validate an NTP server response
 * @param {Buffer} buf Response packet (already matched with isReplyTo)
 * @param {number} t1Ms Local time the request was sent (ms since the Unix epoch)
 * @param {number} t4Ms Local time the response was received (ms since the Unix epoch)
 * @returns {object} Parsed fields, offset, delay and RTT in milliseconds
 * @throws {Error} If the server is not usable for synchronisation
 */
function parseResponse(buf, t1Ms, t4Ms) {
    if (buf.length < NTP_PACKET_SIZE) {
        throw new Error(`Short NTP packet (${buf.length} bytes)`);
    }

    const li = buf[0] >> 6;
    const vn = (buf[0] >> 3) & 0x07;
    const mode = buf[0] & 0x07;
    const stratum = buf[1];
    const refId = formatRefId(buf, stratum);

    if (mode !== MODE_SERVER) {
        throw new Error(`Unexpected NTP mode ${mode} (expected ${MODE_SERVER})`);
    }
    if (vn < 3 || vn > 4) {
        throw new Error(`Unsupported NTP version ${vn}`);
    }
    if (stratum === 0) {
        throw new Error(`Kiss-o'-Death received: ${refId}`);
    }
    if (li === LI_ALARM) {
        throw new Error(`Server clock is not synchronised (LI=3, stratum ${stratum})`);
    }
    if (stratum >= MAX_STRATUM) {
        throw new Error(`Server clock is not synchronised (stratum ${stratum})`);
    }

    const rootDelayMs = buf.readUInt32BE(4) / 65536 * 1000;
    const rootDispersionMs = buf.readUInt32BE(8) / 65536 * 1000;
    const rootDistanceMs = rootDelayMs / 2 + rootDispersionMs;
    if (rootDistanceMs > MAX_ROOT_DISTANCE_SECOND * 1000) {
        throw new Error(`Root distance too large (${rootDistanceMs.toFixed(3)} ms)`);
    }

    const t2 = buf.readBigUInt64BE(32);
    const t3 = buf.readBigUInt64BE(40);
    if (t3 === 0n) {
        throw new Error("Server transmit timestamp is zero");
    }

    const t1 = msToNtpTimestamp(t1Ms);
    const t4 = msToNtpTimestamp(t4Ms);

    // RFC 5905 section 8: offset = ((t2 - t1) + (t3 - t4)) / 2, delay = (t4 - t1) - (t3 - t2)
    const offsetMs = fixedToMs(ntpDiff(t2, t1) + ntpDiff(t3, t4)) / 2;
    const delayMs = fixedToMs(ntpDiff(t4, t1) - ntpDiff(t3, t2));
    const rttMs = t4Ms - t1Ms;

    // Place the server transmit time in the era closest to the local clock
    const serverTime = new Date(Math.round(t4Ms + fixedToMs(ntpDiff(t3, t4))));

    return {
        li,
        vn,
        stratum,
        refId,
        rootDelayMs,
        rootDispersionMs,
        offsetMs,
        delayMs,
        rttMs,
        serverTime,
    };
}

/**
 * Normalise an optional numeric limit from the monitor settings
 * @param {any} value Value from the database or the edit form
 * @returns {number|null} The number, or null if the check is disabled
 */
function toLimit(value) {
    if (value === null || value === undefined || value === "") {
        return null;
    }
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
}

/**
 * Check a parsed response against the per-monitor limits
 * @param {object} result Result of parseResponse()
 * @param {object} limits Limits from the monitor
 * @param {any} limits.expectedStratum Stratum that must match exactly, or empty
 * @param {any} limits.maxStratum Highest acceptable stratum, or empty
 * @param {any} limits.maxOffset Highest acceptable absolute offset in ms, or empty
 * @returns {void}
 * @throws {Error} If a limit is exceeded
 */
function checkLimits(result, { expectedStratum, maxStratum, maxOffset }) {
    const expected = toLimit(expectedStratum);
    const max = toLimit(maxStratum);
    const offsetLimit = toLimit(maxOffset);

    if (expected !== null && result.stratum !== expected) {
        throw new Error(`Stratum ${result.stratum} does not match expected stratum ${expected}`);
    }
    if (max !== null && result.stratum > max) {
        throw new Error(`Stratum ${result.stratum} exceeds maximum stratum ${max}`);
    }
    if (offsetLimit !== null && Math.abs(result.offsetMs) > offsetLimit) {
        throw new Error(`Offset ${formatMs(result.offsetMs, true)} exceeds limit ±${offsetLimit} ms`);
    }
}

/**
 * Format milliseconds for messages
 * @param {number} ms Milliseconds
 * @param {boolean} signed Prefix positive values with "+"
 * @returns {string} Formatted value with unit
 */
function formatMs(ms, signed = false) {
    // Avoid "-0.000" for tiny negative values
    const value = Math.abs(ms) < 0.0005 ? 0 : ms;
    return `${signed && value >= 0 ? "+" : ""}${value.toFixed(3)} ms`;
}

/**
 * Build the heartbeat message for a successful check
 * @param {object} result Result of parseResponse()
 * @returns {string} Message
 */
function formatMessage(result) {
    return `Stratum ${result.stratum} (${result.refId}), offset ${formatMs(result.offsetMs, true)}, `
        + `delay ${formatMs(result.delayMs)}, server time ${result.serverTime.toISOString()}`;
}

/**
 * Send one NTP request and wait for the matching reply
 * @param {string} address IP address of the server
 * @param {number} family 4 or 6
 * @param {number} port UDP port
 * @param {number} timeoutMs Timeout in milliseconds
 * @returns {Promise<{buf: Buffer, t1Ms: number, t4Ms: number}>} Reply and local timestamps
 */
function query(address, family, port, timeoutMs) {
    return new Promise((resolve, reject) => {
        const socket = dgram.createSocket(family === 6 ? "udp6" : "udp4");
        const nonce = crypto.randomBytes(8);
        const request = buildRequest(nonce);
        let t1Ms = 0;

        const timer = setTimeout(() => {
            finish(new Error(`No response from ${address} port ${port} within ${timeoutMs / 1000} s`));
        }, timeoutMs);

        /**
         * Stop the timer, close the socket and settle the promise
         * @param {Error|null} err Error, or null on success
         * @param {object} value Value to resolve with
         * @returns {void}
         */
        function finish(err, value) {
            clearTimeout(timer);
            socket.removeAllListeners("message");
            try {
                socket.close();
            } catch (_) {
                // Already closed
            }
            if (err) {
                reject(err);
            } else {
                resolve(value);
            }
        }

        socket.on("message", (buf) => {
            const t4Ms = nowMs();
            // Discard bogus or stale packets and keep waiting until the timeout
            if (isReplyTo(buf, nonce)) {
                finish(null, {
                    buf,
                    t1Ms,
                    t4Ms,
                });
            }
        });

        socket.on("error", (err) => finish(err));

        // connect() makes the kernel drop datagrams from any other source address/port
        socket.connect(port, address, () => {
            t1Ms = nowMs();
            socket.send(request, (err) => {
                if (err) {
                    finish(err);
                }
            });
        });
    });
}

class NtpMonitor extends MonitorType {
    name = "ntp";

    /**
     * Query the NTP server and check the response
     * @param {Monitor} monitor Monitor to check
     * @param {Heartbeat} heartbeat Heartbeat to fill in
     * @param {UptimeKumaServer} _server Server instance (unused)
     * @returns {Promise<void>}
     * @throws {Error} If the server does not respond or fails a check
     */
    async check(monitor, heartbeat, _server) {
        const timeoutMs = (monitor.timeout > 0 ? monitor.timeout : NTP_DEFAULT_TIMEOUT_SECOND) * 1000;
        const port = Number(monitor.port) || NTP_DEFAULT_PORT;

        const { address, family } = await dns.promises.lookup(monitor.hostname);
        const { buf, t1Ms, t4Ms } = await query(address, family, port, timeoutMs);

        const result = parseResponse(buf, t1Ms, t4Ms);
        checkLimits(result, {
            expectedStratum: monitor.ntpExpectedStratum,
            maxStratum: monitor.ntpMaxStratum,
            maxOffset: monitor.ntpMaxOffset,
        });

        heartbeat.msg = formatMessage(result);
        heartbeat.ping = Math.round(result.rttMs * 1000) / 1000;
        heartbeat.status = UP;
    }
}

module.exports = {
    NtpMonitor,
    buildRequest,
    isReplyTo,
    parseResponse,
    checkLimits,
    formatMessage,
    msToNtpTimestamp,
    query,
};
