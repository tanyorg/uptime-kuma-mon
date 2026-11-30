# uptime-kuma-mon

**uptime-kuma-mon** is a specialized fork of [Uptime Kuma](https://github.com/louislam/uptime-kuma), specifically enhanced with dedicated NTP monitoring capabilities.

---

## Key Feature: NTP Monitoring

Uptime Kuma 2.x ships an **NTP (Network Time Protocol)** monitor. This fork, based on Uptime Kuma 2.5.12, makes that check precise enough for LAN stratum 1 servers.

-   **NTP Server Health**: Monitor the responsiveness and synchronization status of your NTP servers.
-   **Validated replies**: Requests carry a random nonce; replies are matched by origin timestamp and checked for mode, version, Kiss-o'-Death, leap indicator 3 and stratum 16 (RFC 5905).
-   **Sub-millisecond precision**: Offset, delay and round-trip time are measured with microsecond resolution, and time offset thresholds accept fractional milliseconds (e.g. 0.5 ms).
-   **Future Roadmap**: We are committed to further expanding the NTP monitoring suite, focusing on enhancing features such as detailed status metrics and offset visualization.

## Screenshots

### NTP Monitoring Dashboard

<img src="docs/screenshots/status-page.png" width="800" alt="NTP Monitoring Dashboard" />

## Features

This project is built upon the solid foundation of the original tool:

-   **Inheriting all the powerful features from the original Uptime Kuma.**

## Installation

You can deploy **uptime-kuma-mon** using Docker.

```bash
# Clone the repository
git clone [https://github.com/tanyorg/uptime-kuma-mon.git](https://github.com/tanyorg/uptime-kuma-mon.git)
cd uptime-kuma-mon

# Launch via Docker Compose
docker-compose up -d
```

## License

This project is licensed under the **MIT License**.  
See the [LICENSE](LICENSE) file for more details.

## Acknowledgments

-   **Original Project**: [Uptime Kuma](https://github.com/louislam/uptime-kuma) by louislam.
