# KirraGate design (Rasel, 20 Dec 2026)
Firewall OS, separate from KirraNAS (firewall on own hardware/VM, NAS behind it).
- Base: OPNsense (fully open source, FreeBSD) preferred over pfSense (Netgate licensing/trademark limits on redistribution).
- Kirra layer: beginner easy-setup wizard (WAN/LAN, DHCP, WiFi AP guidance, adblock DNS, VPN WireGuard one-click, parental/device groups), KirraWatch log dashboard built-in, backup/restore config to KirraBackup, alerts.
- Do not fork kernel/pf; package as OPNsense plugin/theme + config templates + installer guidance v1.
- MIT for Kirra code; OPNsense BSD licence respected, branding separate.
