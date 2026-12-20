# KirraGate

![KirraGate icon](assets/icon.webp)

Beginner-friendly firewall setup for **OPNsense**: a plain-language wizard
that generates your setup summary, checklist and OPNsense config template,
with KirraWatch log monitoring and optional Wazuh security monitoring.

Part of the Kirra family by Kirra Sync AU: KirraNAS (storage/apps),
KirraEncode (video), KirraBackup (backup), KirraWatch (firewall logs),
KirraGate (firewall).

## Why OPNsense?
OPNsense is fully open source (BSD licence) and redistributable. pfSense
has Netgate licensing/trademark limits that make building a product on it
risky. KirraGate does not fork the firewall engine: it is a wizard,
templates and guidance on top of OPNsense, so security updates flow
upstream. Firewall hardware/VM stays separate from the NAS, which sits
safely behind it.

## Features (v1)
- Setup wizard: WAN/LAN, DHCP range, ad-blocking DNS toggle, WireGuard
  VPN toggle, device groups (Kids / IoT / Guest), review
- Generates: plain-language summary, step checklist, downloadable
  OPNsense `config.xml` template (no passwords/keys inside)
- KirraWatch integration: syslog target + OPNsense remote-logging steps
- Wazuh (optional) panel: status (not installed / configured / running,
  Docker + dashboard health check), one-click **Install Wazuh** that writes
  `wazuh/docker-compose.yml` (manager + indexer + dashboard, pinned 4.9.2,
  ports 1514/1515/514-udp/5601), generates passwords into `config.json`
  (chmod 600, rotate them), writes the ossec syslog snippet + CEF rules,
  and starts the stack if Docker is available. Resource warning up front
  (4 GB+ RAM, 8 GB recommended); most homes should start with KirraWatch only
- Wazuh auto-configuration: OPNsense remote-syslog steps generated with the
  manager address filled in, KirraWatch forwarding note (send to both, or
  KirraWatch forwards CEF), Debian/Windows agent commands pre-filled,
  Open Wazuh dashboard link, test-send syslog button, settings persisted
- KirraBackup note: back up the OPNsense config export on a schedule
- Demo mode, cross-site POST guard

## Quick start
```bash
python3 app.py --demo     # try it with sample settings
python3 app.py            # http://<host>:8769/
```
Docker: `docker compose up -d` then open port 8769.
Debian: `sudo bash install.sh` installs a systemd service.

## Safety
LAN-only, no login in v1: do not port-forward port 8769 or the Wazuh dashboard. Generated Wazuh passwords live in `config.json` and `wazuh/docker-compose.yml` (both git-ignored, chmod 600): rotate them. First Wazuh run needs indexer certificates generated per Wazuh Docker docs, and the ossec snippet merged into the manager config. KirraGate
generates templates and checklists; it does not change your firewall.
Review everything, apply in the OPNsense UI, change default passwords,
and generate WireGuard keys on the firewall itself.

## Licence
MIT, copyright Rasel Mahmud. OPNsense and Wazuh are separate projects
under their own licences; KirraGate branding is separate.
