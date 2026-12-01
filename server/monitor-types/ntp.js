const { MonitorType } = require("./monitor-type");
const { UP } = require("../../src/util");
const crypto = require("crypto");
const dgram = require("dgram");
const dns = require("dns");

const NTP_PACKET_SIZE = 48;

// Seconds between the NTP prime epoch (1900-01-01) and the Unix epoch (1970-01-01)
const NTP_UNIX_OFFSET_SECONDS = 2208988800n;
const TWO_POW_32 = 2 ** 32;
const TWO_POW_64 = 1n << 64n;

const MODE_CLIENT = 3;
const MODE_SERVER = 4;
const LEAP_ALARM = 3;

// Requests per check; the reply with the lowest round-trip delay is used (RFC 5905 section 10)
const NTP_SAMPLES = 3;
// Spacing between requests, as in the iburst of ntpd and chronyd (RFC 8633 section 3.4)
const NTP_SAMPLE_SPACING_MS = 2000;
// Once a reply is in hand, do not wait longer than this for each further reply
const NTP_EXTRA_SAMPLE_TIMEOUT_MS = 2000;

/**
 * Current wall-clock time with sub-millisecond resolution
 * @returns {number} Milliseconds since the Unix epoch
 */
function nowMs() {
    return performance.timeOrigin + performance.now();
}

/**
 * Convert a Unix time to a 64-bit NTP timestamp (RFC 5905 section 6).
 * The era is dropped (modulo 2^64); only differences of timestamps are used.
 * @param {number} ms Milliseconds since the Unix epoch
 * @returns {bigint} Unsigned 32.32 fixed-point NTP timestamp
 */
function msToNTPTimestamp(ms) {
    const us = BigInt(Math.round(ms * 1000)) + NTP_UNIX_OFFSET_SECONDS * 1000000n;
    return ((us << 32n) / 1000000n) % TWO_POW_64;
}

/**
 * Signed difference a - b of two NTP timestamps, in milliseconds.
 * The subtraction wraps modulo 2^64, so the result is correct across NTP era
 * boundaries (e.g. 2036-02-07) as long as the timestamps are within 68 years.
 * @param {bigint} a NTP timestamp
 * @param {bigint} b NTP timestamp
 * @returns {number} Milliseconds
 */
function diffMs(a, b) {
    return (Number(BigInt.asIntN(64, a - b)) / TWO_POW_32) * 1000;
}

/**
 * NTP Monitor Type
 * Monitors NTP servers for availability, time accuracy, and quality metrics
 */
class NTPMonitorType extends MonitorType {
    name = "ntp";

    sampleCount = NTP_SAMPLES;
    sampleSpacingMs = NTP_SAMPLE_SPACING_MS;

    /**
     * @inheritdoc
     */
    async check(monitor, heartbeat, _server) {
        if (!monitor.hostname) {
            throw new Error("Hostname is required");
        }

        const port = monitor.port || 123;
        const timeout = (monitor.timeout || 10) * 1000;

        const ntpResult = await this.querySamples(monitor.hostname, port, timeout);

        const { stratum, offset, rootDispersion, refid, roundTripDelay, leapIndicator, rtt } = ntpResult;

        // The true offset lies within offset +/- delay/2: path asymmetry cannot be measured
        // from the client side (RFC 5905 section 8)
        const offsetError = Math.max(roundTripDelay, 0) / 2;

        // Network round trip as seen by the client (t4 - t1), with microsecond precision
        heartbeat.ping = Math.round(rtt * 1000) / 1000;

        heartbeat.msg = `Stratum: ${stratum}, RefID: ${refid}, Offset: ${formatMs(offset)}±${formatMs(offsetError)}ms, Delay: ${formatMs(roundTripDelay)}ms, Dispersion: ${formatMs(rootDispersion)}ms`;

        if (stratum === 16) {
            throw new Error("NTP server is unsynchronized (stratum 16)");
        }

        if (leapIndicator === LEAP_ALARM) {
            throw new Error(`NTP server is unsynchronized (leap indicator 3, stratum ${stratum})`);
        }

        const stratumThreshold = monitor.ntp_stratum_threshold || 5;
        if (stratum >= stratumThreshold) {
            throw new Error(`Stratum ${stratum} meets or exceeds threshold ${stratumThreshold}`);
        }

        // Only alert when the offset exceeds the threshold even at the edge of its error bound
        const offsetThreshold = monitor.ntp_time_offset_threshold || 1000;
        if (Math.abs(offset) - offsetError >= offsetThreshold) {
            throw new Error(
                `Time offset ${formatMs(offset)}±${formatMs(offsetError)}ms exceeds threshold ${offsetThreshold}ms`
            );
        }

        const dispersionThreshold = monitor.ntp_root_dispersion_threshold || 500;
        if (rootDispersion >= dispersionThreshold) {
            throw new Error(`Root dispersion ${formatMs(rootDispersion)}ms exceeds threshold ${dispersionThreshold}ms`);
        }

        heartbeat.status = UP;
    }

    /**
     * Send several requests and return the reply with the lowest round-trip delay,
     * which carries the smallest offset error (the clock filter idea of RFC 5905 section 10).
     * All requests together stay within the timeout, and once a reply is in hand each further
     * request waits at most NTP_EXTRA_SAMPLE_TIMEOUT_MS. A failed request is skipped as long as
     * another one succeeds; a Kiss-o'-Death stops further requests.
     * @param {string} hostname NTP server hostname or IP
     * @param {number} port NTP server port (usually 123)
     * @param {number} timeout Timeout for the whole check, in milliseconds
     * @returns {Promise<object>} Parsed NTP response data of the best reply
     */
    async querySamples(hostname, port, timeout) {
        const deadline = Date.now() + timeout;
        let best = null;
        let lastError = null;

        for (let i = 0; i < this.sampleCount; i++) {
            if (i > 0) {
                if (deadline - Date.now() <= this.sampleSpacingMs) {
                    break;
                }
                await new Promise((resolve) => setTimeout(resolve, this.sampleSpacingMs));
            }
            const remaining = deadline - Date.now();
            if (remaining <= 0) {
                break;
            }
            try {
                const limit = best ? Math.min(remaining, NTP_EXTRA_SAMPLE_TIMEOUT_MS) : remaining;
                const result = await this.queryNTP(hostname, port, limit);
                if (!best || result.roundTripDelay < best.roundTripDelay) {
                    best = result;
                }
            } catch (err) {
                lastError = err;
                if (err.kissOfDeath) {
                    break;
                }
            }
        }

        if (!best) {
            throw lastError || new Error("NTP request timed out");
        }
        return best;
    }

    /**
     * Query an NTP server via UDP.
     * The socket is connected to the server, so datagrams from other addresses are
     * dropped by the kernel, and replies whose origin timestamp does not match the
     * nonce of the request are discarded as bogus (RFC 5905 section 8).
     * @param {string} hostname NTP server hostname or IP
     * @param {number} port NTP server port (usually 123)
     * @param {number} timeout Timeout in milliseconds
     * @returns {Promise<object>} Parsed NTP response data
     */
    queryNTP(hostname, port, timeout) {
        return new Promise((resolve, reject) => {
            let client = null;
            let settled = false;
            let timeoutHandle = null;

            const finish = (fn, value) => {
                if (settled) {
                    return;
                }
                settled = true;
                clearTimeout(timeoutHandle);
                if (client) {
                    try {
                        client.close();
                    } catch (_) {
                        // Already closed
                    }
                }
                fn(value);
            };

            timeoutHandle = setTimeout(() => {
                finish(reject, new Error("NTP request timed out"));
            }, timeout);

            dns.lookup(hostname, (dnsErr, address, family) => {
                if (settled) {
                    return;
                }
                if (dnsErr) {
                    finish(reject, new Error(`DNS lookup failed for ${hostname}: ${dnsErr.message}`));
                    return;
                }

                client = dgram.createSocket(family === 6 ? "udp6" : "udp4");
                const nonce = crypto.randomBytes(8);
                const ntpPacket = this.createNTPPacket(nonce);
                let t1 = 0;

                client.on("error", (err) => {
                    finish(reject, new Error(`UDP socket error: ${err.message}`));
                });

                client.on("message", (msg) => {
                    const t4 = nowMs();
                    if (!this.isReplyTo(msg, nonce)) {
                        // Bogus or stale packet: ignore it and keep waiting
                        return;
                    }
                    try {
                        finish(resolve, this.parseNTPResponse(msg, t1, t4));
                    } catch (err) {
                        finish(reject, err);
                    }
                });

                client.connect(port, address, () => {
                    t1 = nowMs();
                    client.send(ntpPacket, (err) => {
                        if (err) {
                            finish(reject, new Error(`Failed to send NTP request: ${err.message}`));
                        }
                    });
                });
            });
        });
    }

    /**
     * Create an NTPv4 client request packet (48 bytes, RFC 5905 section 7.3).
     * Byte 0: LI=0 (no warning), VN=4 (NTPv4), Mode=3 (client) = 0x23.
     * The transmit timestamp carries a random nonce instead of the local clock;
     * the server copies it into the origin timestamp of its reply.
     * @param {Buffer} nonce 8 random bytes
     * @returns {Buffer} NTP request packet
     */
    createNTPPacket(nonce = crypto.randomBytes(8)) {
        const packet = Buffer.alloc(NTP_PACKET_SIZE);
        packet[0] = (0 << 6) | (4 << 3) | MODE_CLIENT;
        nonce.copy(packet, 40);
        return packet;
    }

    /**
     * Check whether a datagram answers the request carrying the given nonce
     * @param {Buffer} msg Received datagram
     * @param {Buffer} nonce Nonce sent in the transmit timestamp of the request
     * @returns {boolean} True if the origin timestamp matches the nonce
     */
    isReplyTo(msg, nonce) {
        return msg.length >= NTP_PACKET_SIZE && msg.subarray(24, 32).equals(nonce);
    }

    /**
     * Parse an NTP response packet and calculate offset/delay (RFC 5905 section 8)
     * @param {Buffer} msg NTP response packet (48+ bytes)
     * @param {number} t1 Local time the request was sent, in ms since the Unix epoch
     * @param {number} t4 Local time the response was received, in ms since the Unix epoch
     * @returns {object} Parsed NTP data including stratum, offset, refid, rootDispersion, roundTripDelay
     * @throws {Error} If the packet is malformed, a Kiss-o'-Death, or not a server reply
     */
    parseNTPResponse(msg, t1, t4) {
        if (msg.length < NTP_PACKET_SIZE) {
            throw new Error(`Invalid NTP response: expected 48+ bytes, got ${msg.length}`);
        }

        const leapIndicator = (msg[0] >> 6) & 0x03;
        const version = (msg[0] >> 3) & 0x07;
        const mode = msg[0] & 0x07;
        const stratum = msg[1];

        if (mode !== MODE_SERVER) {
            throw new Error(`Invalid NTP response: mode ${mode}, expected ${MODE_SERVER} (server)`);
        }
        if (version < 3 || version > 4) {
            throw new Error(`Invalid NTP response: unsupported version ${version}`);
        }

        // Reference ID: ASCII for stratum 0-1 (kiss code / clock source), IPv4 address
        // (or the first 32 bits of the MD5 hash of an IPv6 address) for stratum 2+
        let refid;
        if (stratum <= 1) {
            refid = msg
                .toString("latin1", 12, 16)
                .replace(/\0/g, "")
                .replace(/[^\x20-\x7e]/g, "?")
                .trim();
        } else {
            refid = `${msg[12]}.${msg[13]}.${msg[14]}.${msg[15]}`;
        }

        if (stratum === 0) {
            const err = new Error(`NTP server sent Kiss-o'-Death: ${refid}`);
            err.kissOfDeath = true;
            throw err;
        }

        // Root delay / dispersion: unsigned 16.16 fixed-point seconds
        const rootDelay = (msg.readUInt32BE(4) / 65536) * 1000;
        const rootDispersion = (msg.readUInt32BE(8) / 65536) * 1000;

        const t2 = msg.readBigUInt64BE(32);
        const t3 = msg.readBigUInt64BE(40);
        if (t3 === 0n) {
            throw new Error("Invalid NTP response: transmit timestamp is zero");
        }

        const t1ntp = msToNTPTimestamp(t1);
        const t4ntp = msToNTPTimestamp(t4);

        // offset = ((T2 - T1) + (T3 - T4)) / 2
        // delay  = (T4 - T1) - (T3 - T2)
        const offset = (diffMs(t2, t1ntp) + diffMs(t3, t4ntp)) / 2;
        const roundTripDelay = diffMs(t4ntp, t1ntp) - diffMs(t3, t2);

        return {
            leapIndicator,
            version,
            stratum,
            rootDelay,
            rootDispersion,
            refid,
            offset,
            roundTripDelay,
            rtt: t4 - t1,
            // Server transmit time, placed in the NTP era closest to the local clock
            serverTime: new Date(Math.round(t4 + diffMs(t3, t4ntp))),
        };
    }
}

/**
 * Format milliseconds with three decimals, avoiding "-0.000"
 * @param {number} ms Milliseconds
 * @returns {string} Formatted number
 */
function formatMs(ms) {
    return (Math.abs(ms) < 0.0005 ? 0 : ms).toFixed(3);
}

module.exports = {
    NTPMonitorType,
    msToNTPTimestamp,
};
