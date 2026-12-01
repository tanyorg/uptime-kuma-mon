# uptime-kuma-mon

**uptime-kuma-mon** is a specialized fork of [Uptime Kuma](https://github.com/louislam/uptime-kuma), specifically enhanced with dedicated NTP monitoring capabilities.

---

## Key Feature: NTP Monitoring

Uptime Kuma 2.x ships an **NTP (Network Time Protocol)** monitor. This fork, based on Uptime Kuma 2.5.12, makes that check precise enough for LAN stratum 1 servers.

- **NTP Server Health**: Monitor the responsiveness and synchronization status of your NTP servers.
- **Validated replies**: Requests carry a random nonce; replies are matched by origin timestamp and checked for mode, version, Kiss-o'-Death, leap indicator 3 and stratum 16 (RFC 5905).
- **Sub-millisecond precision**: Offset, delay and round-trip time are measured with microsecond resolution, and time offset thresholds accept fractional milliseconds (e.g. 0.5 ms).
- **Fewer false alarms**: Each check sends 3 requests 2 seconds apart and uses the reply with the lowest round-trip delay; the offset is shown with its error bound (±delay/2).
- **Planned**: offset graph.

### Thresholds

A monitor goes DOWN when a value **reaches or exceeds** its threshold (Uptime Kuma 2.x semantics):

| Setting                        | DOWN when                         | Example                         |
| ------------------------------ | --------------------------------- | ------------------------------- |
| Stratum threshold              | stratum >= threshold              | Set 3 to accept stratum 1 and 2 |
| Time offset threshold (ms)     | \|offset\| - delay/2 >= threshold | 0.5 for a LAN stratum 1 server  |
| Root dispersion threshold (ms) | root dispersion >= threshold      | Default 500                     |

The true offset lies within offset ± delay/2, because path asymmetry cannot be measured from the client side (RFC 5905). The offset check therefore only fails when the offset exceeds the threshold even at the edge of that error bound: on a LAN (delay below 1 ms) this barely changes the threshold, while over the Internet (delay of tens of ms) small deviations are not reported. The monitor is meant to confirm that a server keeps a reasonable accuracy; judging the time sources is left to the synchronizing NTP client (chrony, ntpd).

Regardless of the thresholds, a server that is unsynchronized (stratum 16 or leap indicator 3) or answers with a Kiss-o'-Death packet is DOWN.

## Screenshots

### NTP Monitoring Dashboard

<img src="docs/screenshots/status-page.png" width="800" alt="NTP Monitoring Dashboard" />

## Features

This project is built upon the solid foundation of the original tool:

- **Inheriting all the powerful features from the original Uptime Kuma.**

## Installation

The image is built from the official `louislam/uptime-kuma:2.5.12` image with this fork's server code and frontend on top (`Dockerfile.custom`). The frontend is built on the host, which needs Node.js 20.4 or later.

```bash
git clone https://github.com/tanyorg/uptime-kuma-mon.git
cd uptime-kuma-mon

# Build the frontend (dist/)
npm ci
npm run build

# Build and run the image
docker build -f Dockerfile.custom -t uptime-kuma-mon .
docker run -d --name uptime-kuma-mon --restart unless-stopped \
    -p 3001:3001 -v "$PWD/data:/app/data" uptime-kuma-mon
```

Note: `compose.yaml` in this repository is the upstream one and runs the official image, not this fork.

## License

This project is licensed under the **MIT License**.  
See the [LICENSE](LICENSE) file for more details.

## Acknowledgments

- **Original Project**: [Uptime Kuma](https://github.com/louislam/uptime-kuma) by louislam.
