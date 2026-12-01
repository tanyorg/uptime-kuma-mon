const { describe, test } = require("node:test");
const assert = require("node:assert/strict");
const dgram = require("dgram");
const { NTPMonitorType, msToNTPTimestamp } = require("../../server/monitor-types/ntp");
const { UP } = require("../../src/util");

const NONCE = Buffer.from("0123456789abcdef", "hex");

/**
 * Build an NTP server response packet
 * @param {object} opts Header fields and timestamps (ms since the Unix epoch)
 * @returns {Buffer} 48-byte packet
 */
function makeResponse(opts = {}) {
    const {
        li = 0,
        vn = 4,
        mode = 4,
        stratum = 1,
        refid = Buffer.from("GPS\0", "latin1"),
        rootDelay = 0,
        rootDispersion = 0,
        origin = NONCE,
        t2 = 0,
        t3 = 0,
    } = opts;
    const msg = Buffer.alloc(48);
    msg[0] = (li << 6) | (vn << 3) | mode;
    msg[1] = stratum;
    msg.writeUInt32BE(Math.round(rootDelay * 65536), 4);
    msg.writeUInt32BE(Math.round(rootDispersion * 65536), 8);
    refid.copy(msg, 12);
    origin.copy(msg, 24);
    msg.writeBigUInt64BE(t2 ? msToNTPTimestamp(t2) : 0n, 32);
    msg.writeBigUInt64BE(t3 ? msToNTPTimestamp(t3) : 0n, 40);
    return msg;
}

/**
 * Assert that two numbers are equal within a tolerance
 * @param {number} actual Actual value
 * @param {number} expected Expected value
 * @param {number} tolerance Allowed absolute difference
 * @returns {void}
 */
function assertClose(actual, expected, tolerance = 0.001) {
    assert.ok(Math.abs(actual - expected) <= tolerance, `expected ${expected} +- ${tolerance}, got ${actual}`);
}

// The client sends at T1, the server clock is 5 ms ahead, the one-way delay is 10 ms
// and the server holds the packet for 1 ms: offset = 5 ms, delay = 20 ms, RTT = 21 ms
const T1 = Date.UTC(2026, 10, 30, 0, 0, 0);
const T4 = T1 + 21;
const NORMAL = { t2: T1 + 15, t3: T1 + 16 };

describe("NTPMonitorType", () => {
    const ntp = new NTPMonitorType();
    // No pause between the requests of one check in tests
    ntp.sampleSpacingMs = 0;

    test("createNTPPacket() returns an NTPv4 client request carrying the nonce", () => {
        const packet = ntp.createNTPPacket(NONCE);
        assert.strictEqual(packet.length, 48);
        // LI=0, VN=4, Mode=3 => 0x23
        assert.strictEqual(packet[0], 0x23);
        assert.ok(packet.subarray(40, 48).equals(NONCE));
        for (let i = 1; i < 40; i++) {
            assert.strictEqual(packet[i], 0, `byte ${i} should be zero`);
        }
    });

    test("createNTPPacket() uses a random nonce by default", () => {
        const a = ntp.createNTPPacket().subarray(40, 48);
        const b = ntp.createNTPPacket().subarray(40, 48);
        assert.ok(!a.equals(b));
    });

    test("isReplyTo() matches the origin timestamp against the nonce", () => {
        assert.strictEqual(ntp.isReplyTo(makeResponse(NORMAL), NONCE), true);
        assert.strictEqual(ntp.isReplyTo(makeResponse({ ...NORMAL, origin: Buffer.alloc(8) }), NONCE), false);
        assert.strictEqual(ntp.isReplyTo(makeResponse(NORMAL).subarray(0, 47), NONCE), false);
    });

    test("parseNTPResponse() computes offset, delay and RTT", () => {
        const result = ntp.parseNTPResponse(makeResponse({ ...NORMAL, rootDispersion: 0.5 }), T1, T4);
        assert.strictEqual(result.stratum, 1);
        assert.strictEqual(result.leapIndicator, 0);
        assert.strictEqual(result.version, 4);
        assert.strictEqual(result.refid, "GPS");
        assertClose(result.rootDispersion, 500, 0.1);
        assertClose(result.offset, 5);
        assertClose(result.roundTripDelay, 20);
        assertClose(result.rtt, 21);
        assert.strictEqual(result.serverTime.toISOString(), "2026-11-30T00:00:00.016Z");
    });

    test("parseNTPResponse() handles a negative sub-millisecond offset", () => {
        const result = ntp.parseNTPResponse(makeResponse({ t2: T1 + 2.5, t3: T1 + 2.75 }), T1, T1 + 10);
        assertClose(result.offset, -2.375);
        assertClose(result.roundTripDelay, 9.75);
    });

    test("parseNTPResponse() handles the 2036 NTP era rollover", () => {
        // NTP era 1 starts at 2036-02-07T06:28:16Z
        const t1 = Date.UTC(2036, 1, 7, 6, 28, 15, 990);
        const result = ntp.parseNTPResponse(makeResponse({ t2: t1 + 15, t3: t1 + 16 }), t1, t1 + 21);
        assertClose(result.offset, 5);
        assertClose(result.roundTripDelay, 20);
        assert.strictEqual(result.serverTime.toISOString(), "2036-02-07T06:28:16.006Z");
    });

    test("parseNTPResponse() formats a stratum 2+ refid as a dotted quad", () => {
        const msg = makeResponse({ ...NORMAL, stratum: 2, refid: Buffer.from([192, 0, 2, 1]) });
        assert.strictEqual(ntp.parseNTPResponse(msg, T1, T4).refid, "192.0.2.1");
    });

    test("parseNTPResponse() accepts NTPv3 replies", () => {
        assert.strictEqual(ntp.parseNTPResponse(makeResponse({ ...NORMAL, vn: 3 }), T1, T4).version, 3);
    });

    test("parseNTPResponse() rejects packets shorter than 48 bytes", () => {
        const short = Buffer.alloc(20);
        assert.throws(() => ntp.parseNTPResponse(short, 0, 0), /expected 48\+ bytes/);
    });

    test("parseNTPResponse() rejects unusable replies", () => {
        const cases = [
            [{ mode: 3 }, /mode 3, expected 4/],
            [{ vn: 2 }, /unsupported version 2/],
            [{ stratum: 0, refid: Buffer.from("RATE", "latin1") }, /Kiss-o'-Death: RATE/],
            [{ t3: 0 }, /transmit timestamp is zero/],
        ];
        for (const [opts, message] of cases) {
            assert.throws(() => ntp.parseNTPResponse(makeResponse({ ...NORMAL, ...opts }), T1, T4), message);
        }
    });

    /**
     * Run check() with a stubbed queryNTP()
     * @param {object} thresholds Monitor threshold columns
     * @param {object|Array<object|Error>} result Fields to override in the stubbed NTP result,
     *   or one entry per request (an Error entry makes that request fail)
     * @returns {Promise<object>} Heartbeat
     */
    async function checkWith(thresholds, result) {
        const monitor = {
            hostname: "localhost",
            port: 123,
            timeout: 5,
            ntp_stratum_threshold: 5,
            ntp_time_offset_threshold: 1000,
            ntp_root_dispersion_threshold: 500,
            ...thresholds,
        };
        const heartbeat = {};
        const results = Array.isArray(result) ? result : [result];
        let call = 0;
        const originalQuery = ntp.queryNTP;
        ntp.queryNTP = async () => {
            const entry = results[Math.min(call++, results.length - 1)];
            if (entry instanceof Error) {
                throw entry;
            }
            return {
                stratum: 2,
                offset: 1.5,
                rootDispersion: 10.2,
                refid: "GPS",
                roundTripDelay: 5.3,
                leapIndicator: 0,
                rtt: 5.4321,
                ...entry,
            };
        };
        try {
            await ntp.check(monitor, heartbeat, null);
            return heartbeat;
        } finally {
            ntp.queryNTP = originalQuery;
        }
    }

    test("check() throws for stratum 16 (unsynchronized)", async () => {
        await assert.rejects(
            () => checkWith({}, { stratum: 16, refid: "INIT", leapIndicator: 3 }),
            /unsynchronized.*stratum 16/
        );
    });

    test("check() throws for leap indicator 3 (unsynchronized)", async () => {
        await assert.rejects(() => checkWith({}, { stratum: 1, leapIndicator: 3 }), /unsynchronized.*leap indicator 3/);
    });

    test("check() throws when stratum exceeds threshold", async () => {
        await assert.rejects(
            () => checkWith({ ntp_stratum_threshold: 2 }, { stratum: 3 }),
            /Stratum 3 meets or exceeds threshold 2/
        );
    });

    test("check() throws when offset exceeds threshold", async () => {
        await assert.rejects(
            () => checkWith({ ntp_time_offset_threshold: 100 }, { offset: -150.5 }),
            /Time offset -150\.500±2\.650ms exceeds threshold 100ms/
        );
    });

    test("check() tolerates an offset within its error bound of delay/2", async () => {
        // |offset| - delay/2 = 3.534 - 3.335 < 1.5: the deviation may be path asymmetry
        const heartbeat = await checkWith({ ntp_time_offset_threshold: 1.5 }, { offset: -3.534, roundTripDelay: 6.67 });
        assert.strictEqual(heartbeat.status, UP);
        await assert.rejects(
            () => checkWith({ ntp_time_offset_threshold: 1.5 }, { offset: -3.534, roundTripDelay: 0.5 }),
            /Time offset -3\.534±0\.250ms exceeds threshold 1\.5ms/
        );
    });

    test("check() uses the reply with the lowest round-trip delay", async () => {
        const heartbeat = await checkWith({ ntp_time_offset_threshold: 1 }, [
            { offset: -2.5, roundTripDelay: 3.0, rtt: 3.1 },
            { offset: -0.2, roundTripDelay: 0.4, rtt: 0.45 },
            { offset: -1.8, roundTripDelay: 2.0, rtt: 2.1 },
        ]);
        assert.strictEqual(heartbeat.status, UP);
        assert.match(heartbeat.msg, /Offset: -0\.200±0\.200ms/);
        assert.strictEqual(heartbeat.ping, 0.45);
    });

    test("check() succeeds when only some requests are answered", async () => {
        const heartbeat = await checkWith({}, [
            new Error("NTP request timed out"),
            {},
            new Error("NTP request timed out"),
        ]);
        assert.strictEqual(heartbeat.status, UP);
    });

    test("check() fails when no request is answered", async () => {
        await assert.rejects(() => checkWith({}, [new Error("NTP request timed out")]), /timed out/);
    });

    test("check() stops sending after a Kiss-o'-Death", async () => {
        const kod = Object.assign(new Error("NTP server sent Kiss-o'-Death: RATE"), { kissOfDeath: true });
        // A KoD after a good reply: the good reply is used and no further request is sent
        // (a third reply would win on delay and fail the offset threshold)
        const heartbeat = await checkWith({ ntp_time_offset_threshold: 1 }, [
            { offset: 0.1, roundTripDelay: 0.5 },
            kod,
            { offset: 999, roundTripDelay: 0 },
        ]);
        assert.strictEqual(heartbeat.status, UP);
        // A KoD on the first request: DOWN with the KoD message
        await assert.rejects(() => checkWith({}, [kod, {}]), /Kiss-o'-Death: RATE/);
    });

    test("check() supports sub-millisecond offset thresholds", async () => {
        await assert.rejects(
            () => checkWith({ ntp_time_offset_threshold: 0.5 }, { offset: 0.75, roundTripDelay: 0.2 }),
            /Time offset 0\.750±0\.100ms exceeds threshold 0\.5ms/
        );
        const heartbeat = await checkWith({ ntp_time_offset_threshold: 0.5 }, { offset: -0.35, roundTripDelay: 0.2 });
        assert.strictEqual(heartbeat.status, UP);
    });

    test("check() throws when dispersion exceeds threshold", async () => {
        await assert.rejects(
            () => checkWith({ ntp_root_dispersion_threshold: 50 }, { rootDispersion: 100 }),
            /Root dispersion.*exceeds threshold 50ms/
        );
    });

    test("check() sets heartbeat UP when all thresholds pass", async () => {
        const heartbeat = await checkWith({}, {});
        assert.strictEqual(heartbeat.status, UP);
        assert.match(heartbeat.msg, /Stratum: 2/);
        assert.match(heartbeat.msg, /RefID: GPS/);
        assert.match(heartbeat.msg, /Offset: 1\.500±2\.650ms/);
        assert.match(heartbeat.msg, /Dispersion: 10\.200ms/);
        // ping is the client-side round trip time with microsecond precision
        assert.strictEqual(heartbeat.ping, 5.432);
    });

    test("check() does not print a negative zero offset", async () => {
        const heartbeat = await checkWith({}, { offset: -0.0002 });
        assert.match(heartbeat.msg, /Offset: 0\.000±/);
    });

    /**
     * Start a fake NTP server on the loopback interface
     * @param {string} type udp4 or udp6
     * @param {string} address Address to bind
     * @param {boolean} reply Whether to answer requests
     * @returns {Promise<dgram.Socket>} Bound socket
     */
    function startServer(type, address, reply = true) {
        return new Promise((resolve, reject) => {
            const server = dgram.createSocket(type);
            server.on("message", (req, rinfo) => {
                if (!reply) {
                    return;
                }
                const now = Date.now();
                const origin = req.subarray(40, 48);
                // A bogus reply first: the client must ignore it
                server.send(
                    makeResponse({ origin: Buffer.alloc(8, 0xff), stratum: 9, t2: now, t3: now }),
                    rinfo.port,
                    rinfo.address
                );
                server.send(makeResponse({ origin, t2: now, t3: now }), rinfo.port, rinfo.address);
            });
            server.on("error", reject);
            server.bind(0, address, () => resolve(server));
        });
    }

    test("queryNTP() talks to a server over IPv4 and ignores bogus replies", async () => {
        const server = await startServer("udp4", "127.0.0.1");
        try {
            const result = await ntp.queryNTP("127.0.0.1", server.address().port, 2000);
            assert.strictEqual(result.stratum, 1);
            assert.ok(Math.abs(result.offset) < 100);
        } finally {
            server.close();
        }
    });

    test("queryNTP() talks to a server over IPv6", async (t) => {
        let server;
        try {
            server = await startServer("udp6", "::1");
        } catch (_) {
            t.skip("no IPv6 loopback");
            return;
        }
        try {
            const result = await ntp.queryNTP("::1", server.address().port, 2000);
            assert.strictEqual(result.stratum, 1);
        } finally {
            server.close();
        }
    });

    test("queryNTP() times out when the server does not answer", async () => {
        const server = await startServer("udp4", "127.0.0.1", false);
        try {
            await assert.rejects(() => ntp.queryNTP("127.0.0.1", server.address().port, 200), /timed out/);
        } finally {
            server.close();
        }
    });

    test(
        "queryNTP() can reach a public NTP server",
        {
            skip: !!process.env.CI,
        },
        async () => {
            const result = await ntp.queryNTP("time.google.com", 123, 10000);
            assert.strictEqual(typeof result.stratum, "number");
            assert.ok(result.stratum >= 1 && result.stratum <= 15, `stratum should be 1-15, got ${result.stratum}`);
            assert.strictEqual(typeof result.offset, "number");
            assert.strictEqual(typeof result.roundTripDelay, "number");
            assert.strictEqual(typeof result.rootDispersion, "number");
            assert.strictEqual(typeof result.refid, "string");
        }
    );
});
