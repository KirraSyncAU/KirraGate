# KirraGate

![KirraGate icon](assets/icon.webp)

Beginner-friendly firewall setup for **OPNsense**: a plain-language wizard
that generates your setup summary, checklist and OPNsense config template,
with AdGuard Home DNS protection (default ON), KirraWatch log monitoring
and optional Wazuh security monitoring.

Part of the Kirra family by Kirra Sync AU: KirraNAS (storage/apps),
KirraEncode (video), KirraBackup (backup), KirraWatch (firewall logs),
KirraGate (firewall).


<!-- kirra-e8-security -->
## 🛡 Security first — Essential Eight aligned

![Security first](https://img.shields.io/badge/Security-first-6d28d9) ![Essential Eight aligned](https://img.shields.io/badge/Essential%20Eight-aligned-0f766e) ![Password recovery](https://img.shields.io/badge/Password-recovery%20added-16a34a) ![No backdoor](https://img.shields.io/badge/No-backdoor%20%2F%20no%20default%20password-b91c1c)

**KirraGate is built security-first, following the Australian Cyber Security Centre (ACSC) Essential Eight.** Security is not an add-on: it is part of the KirraSyncAU Build SOP applied to every project — secure sign-in, least-privilege access, patching, backups, audit logging, and plain-English guidance for normal users. *(Essential Eight aligned/followed — this is a design and build standard, not a formal ACSC certification.)*

- **No separate app password to steal or forget** — access is protected by KirraNAS Gatekeeper with one KirraNAS login (SSO), per-app allow/deny ACLs, and the same secure sign-in screen shown below.
- **Password recovery added at the KirraNAS layer** — one-use recovery codes shown once at setup (copy / download / print, saved-securely tick), TOTP two-factor authentication, NAS-admin reset, and local console recovery for the owner. **No backdoor and no default/master password.**
- **Account protection** — failed-login lockout, sessions cleared on reset, and recovery attempts audit-logged.
- **Essential Eight in practice** — application control and patching guidance, restricted admin privileges, multi-factor authentication, regular backups with restore testing, and hardening defaults are built into setup, Pre-Install/Post-Install and Help guidance across KirraSyncAU apps.

![KirraGate secure sign-in — password eye, strength meter, Essential Eight card and password recovery](docs/screenshots/login-essential-eight.svg)

📖 Full guide: [docs/ACCOUNT-RECOVERY.md](docs/ACCOUNT-RECOVERY.md) — recovery codes, 2FA, SSO/console reset, and what to do if you are locked out.
<!-- /kirra-e8-security -->

## ⭐ Agent Actions (planned)

Coming via KirraWatch: a visible **Agent Actions** log reporting every agent task in plain English with expandable technical detail, Cases auto-created and auto-closed only when verified, and an **Action Needed** list for anything waiting on you. *Planned, not yet built.*

## Why OPNsense?
OPNsense is fully open source (BSD licence) and redistributable.
KirraGate does not fork the firewall engine: it is a wizard,
templates and guidance on top of OPNsense, so security updates flow
upstream. Firewall hardware/VM stays separate from the NAS, which sits
safely behind it.

## Features (v1)
- Setup wizard: WAN/LAN, DHCP range, AdGuard protection toggles, WireGuard
  VPN toggle, device groups (Kids / IoT / Guest), review
- Generates: plain-language summary, step checklist, downloadable
  OPNsense `config.xml` template (no passwords/keys inside)
- Protection panel (AdGuard Home, **default ON**): status, one-click
  **Install AdGuard** writing `adguard/docker-compose.yml`
  (adguard/adguardhome, ports 53 tcp/udp, 3000 setup, 80 admin, work/conf
  volumes) + generated `conf/AdGuardHome.yaml` (downloadable), started if
  Docker is available. Auto-configuration: upstream DNS choice
  (Cloudflare/Quad9 DoH), blocklists (AdGuard DNS filter + OISD for
  ads/trackers, URLhaus + Phishing Army for malware/phishing URLs, adult
  list behind the family toggle), safe browsing, family/safe-search toggle,
  app-protection presets (block social / video / gaming service categories),
  custom allow/block domain lists. Plain-language wizard toggles: ads &
  trackers ON, malware/phishing ON, family filter optional, app checkboxes.
  OPNsense DHCP guidance points LAN DNS at AdGuard only, with test-DNS steps
  (nslookup a known ad domain, check Query Log). Set the AdGuard admin
  password on first run; LAN-only, never port-forward DNS/admin; port 53
  must be free on the host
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

## Quick install (Debian/Ubuntu)

One command — installs Python, downloads KirraGate to
`/opt/kirragate`, creates a systemd service and starts it:

```bash
curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/kirragate/main/install.sh | sudo bash
```

Then open `http://<host>:8769/` on your LAN.

Add `--with-docker` for the one-click Docker installs in the dashboard:

```bash
curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/kirragate/main/install.sh | sudo bash -s -- --with-docker
```

Options: `--with-docker` / `--no-docker`, `--branch NAME`, `--dry-run`
(print actions, change nothing), `--uninstall` (add `--purge` to also
delete `/opt/kirragate`). Re-running the installer updates in place and
preserves `config.json` and state.

Manual install:

```bash
git clone https://github.com/KirraSyncAU/kirragate.git
cd kirragate
cp config.example.json config.json   # edit as needed
python3 app.py                       # http://localhost:8769/
```

> LAN only: no login in v1 — never port-forward port 8769.

## Quick start
```bash
python3 app.py --demo     # try it with sample settings
python3 app.py            # http://<host>:8769/
```
Docker: `docker compose up -d` then open port 8769.
Debian: `sudo bash install.sh` installs a systemd service.

## Image / ISO (planned)

KirraGate is a layer on OPNsense, not a fork: image plan, config-bundle
route and safety rules in [docs/ISO.md](docs/ISO.md).

## Safety
LAN-only, no login in v1: do not port-forward port 8769, the Wazuh dashboard, or AdGuard DNS (53)/admin. Generated Wazuh passwords live in `config.json` and `wazuh/docker-compose.yml` (both git-ignored, chmod 600): rotate them. First Wazuh run needs indexer certificates generated per Wazuh Docker docs, and the ossec snippet merged into the manager config. KirraGate
generates templates and checklists; it does not change your firewall.
Review everything, apply in the OPNsense UI, change default passwords,
and generate WireGuard keys on the firewall itself.

## ⬇ Agent download

**No KirraGate agent exists yet — there is nothing to download, and
no placeholder binary is offered.** KirraGate today is the OPNsense
setup wizard/templates; monitoring agents are KirraWatch's (and
optional third-party Wazuh agents, whose install commands the Wazuh
panel pre-fills — those download from Wazuh, not from here).

When a KirraGate agent ships, it will follow the Kirra agent
download standard (see KirraNAS `docs/agent-download-standard.md`):
an **Integrations → Agent download** section beside the token
panel listing the Windows EXE / MSI / BuildKit with version,
SHA-256 computed from the real built file, and install steps; no
binary committed to GitHub, downloadable from the portal only when
the real file is placed in `agent-downloads/`, otherwise
BuildKit/source + GitHub releases links.

## Help → About

In the app: **❓ Help → ⭐ About** (no separate About tab) — version/build, [repository](https://github.com/KirraSyncAU/KirraGate) + [organisation](https://github.com/KirraSyncAU), [releases/updates](https://github.com/KirraSyncAU/KirraGate/releases), [changelog](https://github.com/KirraSyncAU/KirraGate/blob/main/CHANGELOG.md), [report an issue](https://github.com/KirraSyncAU/KirraGate/issues), credit (Rasel Mahmud, founder — concept, idea and project management; Ashi and Arizrah developers), MIT, KirraSyncAU@gmail.com, and Copy system info (no secrets). The small version in the header/footer opens About.

## Licence
MIT, copyright Rasel Mahmud. OPNsense and Wazuh are separate projects
under their own licences; KirraGate branding is separate.

## Copyright

Copyright and takedown notices: see [COPYRIGHT.md](COPYRIGHT.md) — contact **KirraSyncAU@gmail.com**.
