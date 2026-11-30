const { genSecret, DOWN, log} = require("../src/util");
const utilServer = require("../server/util-server");
const Discord = require("../server/notification-providers/discord");
const axios = require("axios");
const { UptimeKumaServer } = require("../server/uptime-kuma-server");
const Database = require("../server/database");
const {Settings} = require("../server/settings");
const fs = require("fs");
const dayjs = require("dayjs");
dayjs.extend(require("dayjs/plugin/utc"));
dayjs.extend(require("dayjs/plugin/timezone"));

jest.mock("axios");

describe("Test parseCertificateInfo", () => {
    it("should handle undefined", async () => {
        const parseCertificateInfo = utilServer.__getPrivateFunction("parseCertificateInfo");
        const info = parseCertificateInfo(undefined);
        expect(info).toEqual(undefined);
    }, 5000);

    it("should handle normal cert chain", async () => {
        const parseCertificateInfo = utilServer.__getPrivateFunction("parseCertificateInfo");

        const chain1 = {
            fingerprint: "CF:2C:F3:6A:FE:6B:10:EC:44:77:C8:95:BB:96:2E:06:1F:0E:15:DA",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        const chain2 = {
            fingerprint: "A0:31:C4:67:82:E6:E6:C6:62:C2:C8:7C:76:DA:9A:A6:2C:CA:BD:8E",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        const chain3 = {
            fingerprint: "5F:B7:EE:06:33:E2:59:DB:AD:0C:4C:9A:E6:D3:8F:1A:61:C7:DC:25",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        chain1.issuerCertificate = chain2;
        chain2.issuerCertificate = chain3;
        chain3.issuerCertificate = chain3;

        const info = parseCertificateInfo(chain1);
        expect(chain1).toEqual(info);
    }, 5000);

    it("should handle cert chain with strange circle", async () => {
        const parseCertificateInfo = utilServer.__getPrivateFunction("parseCertificateInfo");

        const chain1 = {
            fingerprint: "CF:2C:F3:6A:FE:6B:10:EC:44:77:C8:95:BB:96:2E:06:1F:0E:15:DA",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        const chain2 = {
            fingerprint: "A0:31:C4:67:82:E6:E6:C6:62:C2:C8:7C:76:DA:9A:A6:2C:CA:BD:8E",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        const chain3 = {
            fingerprint: "5F:B7:EE:06:33:E2:59:DB:AD:0C:4C:9A:E6:D3:8F:1A:61:C7:DC:25",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        const chain4 = {
            fingerprint: "haha",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        chain1.issuerCertificate = chain2;
        chain2.issuerCertificate = chain3;
        chain3.issuerCertificate = chain4;
        chain4.issuerCertificate = chain2;

        const info = parseCertificateInfo(chain1);
        expect(chain1).toEqual(info);
    }, 5000);

    it("should handle cert chain with last undefined (should be happen in real, but just in case)", async () => {
        const parseCertificateInfo = utilServer.__getPrivateFunction("parseCertificateInfo");

        const chain1 = {
            fingerprint: "CF:2C:F3:6A:FE:6B:10:EC:44:77:C8:95:BB:96:2E:06:1F:0E:15:DA",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        const chain2 = {
            fingerprint: "A0:31:C4:67:82:E6:E6:C6:62:C2:C8:7C:76:DA:9A:A6:2C:CA:BD:8E",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        const chain3 = {
            fingerprint: "5F:B7:EE:06:33:E2:59:DB:AD:0C:4C:9A:E6:D3:8F:1A:61:C7:DC:25",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        const chain4 = {
            fingerprint: "haha",
            valid_from: "Oct 22 12:00:00 2013 GMT",
            valid_to: "Oct 22 12:00:00 2028 GMT",
            subjectaltname: "DNS:www.example.org, DNS:example.com, DNS:example.edu, DNS:example.net, DNS:example.org, DNS:www.example.com, DNS:www.example.edu, DNS:www.example.net",
        };

        chain1.issuerCertificate = chain2;
        chain2.issuerCertificate = chain3;
        chain3.issuerCertificate = chain4;
        chain4.issuerCertificate = undefined;

        const info = parseCertificateInfo(chain1);
        expect(chain1).toEqual(info);
    }, 5000);
});

describe("Test genSecret", () => {

    beforeAll(() => {

    });

    it("should be correct length", () => {
        let secret = genSecret(-1);
        expect(secret).toEqual("");

        secret = genSecret(0);
        expect(secret).toEqual("");

        secret = genSecret(1);
        expect(secret.length).toEqual(1);

        secret = genSecret(2);
        expect(secret.length).toEqual(2);

        secret = genSecret(64);
        expect(secret.length).toEqual(64);

        secret = genSecret(9000);
        expect(secret.length).toEqual(9000);

        secret = genSecret(90000);
        expect(secret.length).toEqual(90000);
    });

    it("should contain first and last possible chars", () => {
        let secret = genSecret(90000);
        expect(secret).toContain("A");
        expect(secret).toContain("9");
    });
});

describe("Test reset-password", () => {
    it("should able to run", async () => {
        await require("../extra/reset-password").main();
    }, 120000);
});

describe("Test Discord Notification Provider", () => {
    const hostname = "discord.com";
    const port = 1337;

    const sendNotification = async (hostname, port, type) => {
        const discordProvider = new Discord();

        axios.post.mockResolvedValue({});

        await discordProvider.send(
            {
                discordUsername: "Uptime Kuma",
                discordWebhookUrl: "https://discord.com",
            },
            "test message",
            {
                type,
                hostname,
                port,
            },
            {
                status: DOWN,
            }
        );
    };

    it("should send hostname for ping monitors", async () => {
        await sendNotification(hostname, null, "ping");
        expect(axios.post.mock.lastCall[1].embeds[0].fields[1].value).toBe(hostname);
    });

    it.each([ "dns", "port", "steam" ])("should send hostname for %p monitors", async (type) => {
        await sendNotification(hostname, port, type);
        expect(axios.post.mock.lastCall[1].embeds[0].fields[1].value).toBe(`${hostname}:${port}`);
    });
});

describe("The function filterAndJoin", () => {
    it("should join and array of strings to one string", () => {
        const result = utilServer.filterAndJoin([ "one", "two", "three" ]);
        expect(result).toBe("onetwothree");
    });

    it("should join strings using a given connector", () => {
        const result = utilServer.filterAndJoin([ "one", "two", "three" ], "-");
        expect(result).toBe("one-two-three");
    });

    it("should filter null, undefined and empty strings before joining", () => {
        const result = utilServer.filterAndJoin([ undefined, "", "three" ], "--");
        expect(result).toBe("three");
    });

    it("should return an empty string if all parts are filtered out", () => {
        const result = utilServer.filterAndJoin([ undefined, "", "" ], "--");
        expect(result).toBe("");
    });
});

describe("Test uptimeKumaServer.getClientIP()", () => {
    it("should able to get a correct client IP", async () => {
        Database.init({
            "data-dir": "./data/test"
        });

        if (! fs.existsSync(Database.path)) {
            log.info("server", "Copying Database");
            fs.copyFileSync(Database.templatePath, Database.path);
        }

        await Database.connect(true);
        await Database.patch();

        const fakeSocket = {
            client: {
                conn: {
                    remoteAddress: "192.168.10.10",
                    request: {
                        headers: {
                        }
                    }
                }
            }
        }
        const server = Object.create(UptimeKumaServer.prototype);
        let ip = await server.getClientIP(fakeSocket);

        await Settings.set("trustProxy", false);
        expect(await Settings.get("trustProxy")).toBe(false);
        expect(ip).toBe("192.168.10.10");

        fakeSocket.client.conn.request.headers["x-forwarded-for"] = "10.10.10.10";
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("192.168.10.10");

        fakeSocket.client.conn.request.headers["x-real-ip"] = "20.20.20.20";
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("192.168.10.10");

        await Settings.set("trustProxy", true);
        expect(await Settings.get("trustProxy")).toBe(true);

        fakeSocket.client.conn.request.headers["x-forwarded-for"] = "10.10.10.10";
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("10.10.10.10");

        // x-real-ip
        delete fakeSocket.client.conn.request.headers["x-forwarded-for"];
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("20.20.20.20");

        fakeSocket.client.conn.request.headers["x-forwarded-for"] = "2001:db8:85a3:8d3:1319:8a2e:370:7348";
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("2001:db8:85a3:8d3:1319:8a2e:370:7348");

        fakeSocket.client.conn.request.headers["x-forwarded-for"] = "203.0.113.195";
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("203.0.113.195");

        fakeSocket.client.conn.request.headers["x-forwarded-for"] = "203.0.113.195, 2001:db8:85a3:8d3:1319:8a2e:370:7348";
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("203.0.113.195");

        fakeSocket.client.conn.request.headers["x-forwarded-for"] = "203.0.113.195,2001:db8:85a3:8d3:1319:8a2e:370:7348,150.172.238.178";
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("203.0.113.195");

        // Elements are comma-separated, with optional whitespace surrounding the commas.
        fakeSocket.client.conn.request.headers["x-forwarded-for"] = "203.0.113.195 , 2001:db8:85a3:8d3:1319:8a2e:370:7348,150.172.238.178";
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("203.0.113.195");

        fakeSocket.client.conn.remoteAddress = "2001:db8::1";
        fakeSocket.client.conn.request.headers = {};
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("2001:db8::1");

        fakeSocket.client.conn.remoteAddress = "::ffff:127.0.0.1";
        fakeSocket.client.conn.request.headers = {};
        ip = await server.getClientIP(fakeSocket);
        expect(ip).toBe("127.0.0.1");

        await Database.close();
    }, 120000);
});

describe("Test NTP monitor type", () => {
    const dgram = require("dgram");
    const {
        buildRequest,
        isReplyTo,
        parseResponse,
        checkLimits,
        formatMessage,
        msToNtpTimestamp,
        query,
    } = require("../server/monitor-types/ntp-monitor-type");

    const nonce = Buffer.from("0123456789abcdef", "hex");

    /**
     * Build a server response packet
     * @param {object} opts Header fields and timestamps (ms since the Unix epoch)
     * @returns {Buffer} 48-byte packet
     */
    function makeResponse(opts = {}) {
        const {
            li = 0,
            vn = 4,
            mode = 4,
            stratum = 1,
            refId = Buffer.from("GPS\0", "latin1"),
            rootDelay = 0,
            rootDispersion = 0,
            origin = nonce,
            t2Ms = 0,
            t3Ms = 0,
        } = opts;
        const buf = Buffer.alloc(48);
        buf[0] = (li << 6) | (vn << 3) | mode;
        buf[1] = stratum;
        buf.writeUInt32BE(Math.round(rootDelay * 65536), 4);
        buf.writeUInt32BE(Math.round(rootDispersion * 65536), 8);
        refId.copy(buf, 12);
        origin.copy(buf, 24);
        buf.writeBigUInt64BE(t2Ms ? msToNtpTimestamp(t2Ms) : 0n, 32);
        buf.writeBigUInt64BE(t3Ms ? msToNtpTimestamp(t3Ms) : 0n, 40);
        return buf;
    }

    // Client sends at t1, the server clock is 5 ms ahead, one-way delay is 10 ms
    // and the server holds the packet for 1 ms: offset = 5 ms, delay = 20 ms, RTT = 21 ms
    const t1 = Date.UTC(2026, 10, 30, 0, 0, 0);
    const normal = { t2Ms: t1 + 15, t3Ms: t1 + 16 };
    const t4 = t1 + 21;

    it("should build an NTPv4 client request carrying the nonce", () => {
        const req = buildRequest(nonce);
        expect(req.length).toBe(48);
        expect(req[0]).toBe(0x23);
        expect(req.subarray(40, 48).equals(nonce)).toBe(true);
        expect(req.subarray(1, 40).every((b) => b === 0)).toBe(true);
    });

    it("should only accept replies whose origin timestamp matches the nonce", () => {
        expect(isReplyTo(makeResponse(normal), nonce)).toBe(true);
        expect(isReplyTo(makeResponse({ ...normal, origin: Buffer.alloc(8) }), nonce)).toBe(false);
        expect(isReplyTo(makeResponse(normal).subarray(0, 47), nonce)).toBe(false);
    });

    it("should compute offset, delay and RTT", () => {
        const r = parseResponse(makeResponse(normal), t1, t4);
        expect(r.stratum).toBe(1);
        expect(r.refId).toBe("GPS");
        expect(r.offsetMs).toBeCloseTo(5, 3);
        expect(r.delayMs).toBeCloseTo(20, 3);
        expect(r.rttMs).toBeCloseTo(21, 3);
        expect(r.serverTime.toISOString()).toBe("2026-11-30T00:00:00.016Z");
    });

    it("should handle a negative offset", () => {
        const r = parseResponse(makeResponse({ t2Ms: t1 + 2.5, t3Ms: t1 + 2.75 }), t1, t1 + 10);
        expect(r.offsetMs).toBeCloseTo(-2.375, 3);
        expect(r.delayMs).toBeCloseTo(9.75, 3);
    });

    it("should handle the 2036 NTP era rollover", () => {
        // NTP era 1 starts at 2036-02-07T06:28:16Z
        const before = Date.UTC(2036, 1, 7, 6, 28, 15, 990);
        const r = parseResponse(makeResponse({ t2Ms: before + 15, t3Ms: before + 16 }), before, before + 21);
        expect(r.offsetMs).toBeCloseTo(5, 3);
        expect(r.delayMs).toBeCloseTo(20, 3);
        expect(r.serverTime.toISOString()).toBe("2036-02-07T06:28:16.006Z");
    });

    it("should format a stratum 2+ reference ID as a dotted quad", () => {
        const r = parseResponse(makeResponse({ ...normal, stratum: 2, refId: Buffer.from([ 192, 0, 2, 1 ]) }), t1, t4);
        expect(r.refId).toBe("192.0.2.1");
    });

    it("should reject unusable responses", () => {
        const cases = [
            [ { mode: 3 }, /mode 3/ ],
            [ { vn: 2 }, /version 2/ ],
            [ { stratum: 0, refId: Buffer.from("RATE", "latin1") }, /Kiss-o'-Death received: RATE/ ],
            [ { li: 3 }, /LI=3/ ],
            [ { stratum: 16 }, /stratum 16/ ],
            [ { rootDispersion: 1.5 }, /Root distance/ ],
            [ { t3Ms: 0 }, /transmit timestamp is zero/ ],
        ];
        for (const [ opts, message ] of cases) {
            expect(() => parseResponse(makeResponse({ ...normal, ...opts }), t1, t4)).toThrow(message);
        }
    });

    it("should check the per-monitor limits", () => {
        const r = parseResponse(makeResponse({ ...normal, stratum: 2 }), t1, t4);
        expect(() => checkLimits(r, {})).not.toThrow();
        expect(() => checkLimits(r, { expectedStratum: "", maxStratum: "", maxOffset: "" })).not.toThrow();
        expect(() => checkLimits(r, { expectedStratum: 2, maxStratum: 2, maxOffset: 5.5 })).not.toThrow();
        expect(() => checkLimits(r, { expectedStratum: 1 })).toThrow(/does not match expected stratum 1/);
        expect(() => checkLimits(r, { maxStratum: 1 })).toThrow(/exceeds maximum stratum 1/);
        expect(() => checkLimits(r, { maxOffset: 4 })).toThrow(/Offset \+5\.000 ms exceeds limit ±4 ms/);
    });

    it("should build the heartbeat message", () => {
        const r = parseResponse(makeResponse(normal), t1, t4);
        expect(formatMessage(r)).toBe(
            "Stratum 1 (GPS), offset +5.000 ms, delay 20.000 ms, server time 2026-11-30T00:00:00.016Z"
        );
        expect(formatMessage({ ...r, offsetMs: -0.0002 })).toMatch(/offset \+0\.000 ms,/);
    });

    /**
     * Start a fake NTP server
     * @param {string} type udp4 or udp6
     * @param {string} address Address to bind
     * @param {boolean} reply Whether to answer requests
     * @returns {Promise<dgram.Socket>} Bound socket
     */
    function startServer(type, address, reply = true) {
        return new Promise((resolve, reject) => {
            const server = dgram.createSocket(type);
            server.on("message", (msg, rinfo) => {
                if (!reply) {
                    return;
                }
                const now = Date.now();
                const xmt = msg.subarray(40, 48);
                // A bogus packet first: it must be ignored by the client
                server.send(makeResponse({ origin: Buffer.alloc(8, 0xff), t2Ms: now, t3Ms: now }), rinfo.port, rinfo.address);
                server.send(makeResponse({ origin: xmt, t2Ms: now, t3Ms: now }), rinfo.port, rinfo.address);
            });
            server.on("error", reject);
            server.bind(0, address, () => resolve(server));
        });
    }

    it("should query a server over IPv4 and ignore bogus packets", async () => {
        const server = await startServer("udp4", "127.0.0.1");
        try {
            const { buf, t1Ms, t4Ms } = await query("127.0.0.1", 4, server.address().port, 2000);
            const r = parseResponse(buf, t1Ms, t4Ms);
            expect(r.stratum).toBe(1);
            expect(Math.abs(r.offsetMs)).toBeLessThan(100);
        } finally {
            server.close();
        }
    });

    it("should query a server over IPv6", async () => {
        let server;
        try {
            server = await startServer("udp6", "::1");
        } catch (e) {
            // No IPv6 loopback in this environment
            return;
        }
        try {
            const { buf } = await query("::1", 6, server.address().port, 2000);
            expect(buf.length).toBe(48);
        } finally {
            server.close();
        }
    });

    it("should time out when the server does not answer", async () => {
        const server = await startServer("udp4", "127.0.0.1", false);
        try {
            await expect(query("127.0.0.1", 4, server.address().port, 200)).rejects.toThrow(/No response/);
        } finally {
            server.close();
        }
    });
});
