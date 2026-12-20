#!/usr/bin/env python3
"""KirraGate v1 - beginner firewall setup wizard for OPNsense.

Python standard library only. Generates a plain-language setup summary,
an OPNsense config.xml template/snippet, KirraWatch syslog instructions,
and an optional Wazuh single-node docker-compose. It does not change any
firewall itself: review, then apply in OPNsense.
"""
import argparse, html, ipaddress, json, os, secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = 8769

DEFAULTS = {
    "hostname": "kirragate", "domain": "home.lan",
    "wan_type": "dhcp", "wan_ip": "", "wan_gateway": "",
    "lan_ip": "192.168.1.1", "lan_prefix": "24",
    "dhcp_start": "192.168.1.100", "dhcp_end": "192.168.1.199",
    "adblock_dns": True, "dns_upstream": "1.1.1.1",
    "wireguard": True, "wg_port": "51820", "wg_network": "10.10.10.1/24",
    "group_kids": True, "group_iot": True, "group_guest": True,
    "kirrawatch_host": "192.168.1.10", "kirrawatch_port": "5514",
    "wazuh_host": "192.168.1.11",
}

def esc(x): return html.escape(str(x), quote=True)

def validate(c):
    errs = []
    for k in ("lan_ip", "dhcp_start", "dhcp_end", "dns_upstream", "kirrawatch_host", "wazuh_host"):
        try: ipaddress.ip_address(c[k])
        except Exception: errs.append(f"{k} is not a valid IP address")
    if c["wan_type"] == "static":
        for k in ("wan_ip", "wan_gateway"):
            try: ipaddress.ip_address(c[k])
            except Exception: errs.append(f"{k} is required for static WAN")
    try:
        p = int(c["lan_prefix"]); assert 8 <= p <= 30
    except Exception: errs.append("lan_prefix must be 8-30")
    for k in ("wg_port", "kirrawatch_port"):
        try:
            v = int(c[k]); assert 1 <= v <= 65535
        except Exception: errs.append(f"{k} must be a port number")
    if not errs:
        net = ipaddress.ip_network(f"{c['lan_ip']}/{c['lan_prefix']}", strict=False)
        for k in ("dhcp_start", "dhcp_end"):
            if ipaddress.ip_address(c[k]) not in net:
                errs.append(f"{k} is outside the LAN network {net}")
        if ipaddress.ip_address(c["dhcp_start"]) > ipaddress.ip_address(c["dhcp_end"]):
            errs.append("DHCP start must be before DHCP end")
    return errs

def groups(c):
    g = []
    if c["group_kids"]: g.append(("Kids", "Filtered DNS, no port-forwarding, scheduled bedtime rule (set times in OPNsense)."))
    if c["group_iot"]: g.append(("IoT", "Internet-only segment: smart devices cannot reach computers or NAS shares."))
    if c["group_guest"]: g.append(("Guest", "Internet-only, client isolation on Wi-Fi, no LAN access."))
    return g

def summary(c):
    lines = [
        f"Firewall name: {c['hostname']}.{c['domain']}",
        f"Internet (WAN): {'automatic (DHCP from your provider)' if c['wan_type']=='dhcp' else 'static '+c['wan_ip']+' via gateway '+c['wan_gateway']}",
        f"Home network (LAN): gateway {c['lan_ip']}/{c['lan_prefix']}",
        f"DHCP addresses for devices: {c['dhcp_start']} to {c['dhcp_end']}",
        f"Ad-blocking DNS: {'ON (upstream '+c['dns_upstream']+')' if c['adblock_dns'] else 'off'}",
        f"WireGuard VPN (remote access home): {'ON, UDP port '+c['wg_port']+', tunnel '+c['wg_network'] if c['wireguard'] else 'off'}",
    ]
    for name, desc in groups(c): lines.append(f"Device group {name}: {desc}")
    lines.append(f"KirraWatch logs: send syslog to {c['kirrawatch_host']}:{c['kirrawatch_port']} (UDP)")
    lines.append("Config backup: schedule KirraBackup to copy the OPNsense config.xml export; restore is one file upload in OPNsense.")
    return lines

def checklist(c):
    items = [
        "Install OPNsense on the firewall box/VM (2 network ports: WAN + LAN).",
        "Connect WAN to modem/provider, LAN to your switch/access point. Do not put the NAS on WAN.",
        f"Set LAN address to {c['lan_ip']}/{c['lan_prefix']} and DHCP range {c['dhcp_start']}–{c['dhcp_end']} (Services > DHCPv4).",
        "Change the OPNsense admin password and enable HTTPS-only web access from LAN.",
    ]
    if c["adblock_dns"]:
        items.append(f"Enable Unbound DNS blocklists (Services > Unbound > Blocklist) and set upstream {c['dns_upstream']}; point DHCP DNS to {c['lan_ip']}.")
    if c["wireguard"]:
        items.append(f"Enable WireGuard (VPN > WireGuard), listen UDP {c['wg_port']}, tunnel {c['wg_network']}; create one peer per phone/laptop and scan the QR code. Forward UDP {c['wg_port']} only if the firewall is behind another router.")
    for name, desc in groups(c):
        items.append(f"Create alias/VLAN or Wi-Fi SSID for {name}: {desc}")
    items += [
        f"Send logs to KirraWatch: System > Settings > Logging > Remote, target {c['kirrawatch_host']}:{c['kirrawatch_port']} UDP, enable firewall + DHCP + DNS logs.",
        "Export config (System > Configuration > Backups) and add it to KirraBackup on a schedule. Test restore once.",
        "Enable automatic OPNsense updates check; reboot test and confirm internet, DNS and VPN still work.",
    ]
    return items

def opnsense_xml(c):
    wan = "<ipaddr>dhcp</ipaddr>" if c["wan_type"] == "dhcp" else f"<ipaddr>{esc(c['wan_ip'])}</ipaddr><gateway>{esc(c['wan_gateway'])}</gateway>"
    aliases = "".join(
        f"    <alias><name>{n.lower()}</name><type>host</type><descr>KirraGate {n} device group - add device IPs</descr></alias>\n"
        for n, _ in groups(c))
    wg = f"""
  <!-- WireGuard: enable in VPN > WireGuard; listen port {esc(c['wg_port'])}, tunnel {esc(c['wg_network'])}.
       Create server + peers in the UI so keys are generated on the firewall, never pasted from a template. -->""" if c["wireguard"] else ""
    return f"""<?xml version="1.0"?>
<!-- KirraGate generated OPNsense config TEMPLATE for {esc(c['hostname'])}.
     Review carefully. Prefer applying settings in the OPNsense UI using the
     KirraGate checklist; a full config.xml restore replaces the whole config.
     No passwords or keys are included - set them on the firewall. -->
<opnsense>
  <system>
    <hostname>{esc(c['hostname'])}</hostname>
    <domain>{esc(c['domain'])}</domain>
    <dnsserver>{esc(c['dns_upstream'])}</dnsserver>
  </system>
  <interfaces>
    <wan><enable>1</enable>{wan}</wan>
    <lan><enable>1</enable><ipaddr>{esc(c['lan_ip'])}</ipaddr><subnet>{esc(c['lan_prefix'])}</subnet></lan>
  </interfaces>
  <dhcpd><lan><enable>1</enable>
    <range><from>{esc(c['dhcp_start'])}</from><to>{esc(c['dhcp_end'])}</to></range>
    <dnsserver>{esc(c['lan_ip'])}</dnsserver>
  </lan></dhcpd>
  <unbound><enable>1</enable><!-- adblock: {'enable blocklists in Services > Unbound > Blocklist' if c['adblock_dns'] else 'blocklists off'} --></unbound>
  <syslog>
    <remoteserver>{esc(c['kirrawatch_host'])}</remoteserver>
    <remoteserverport>{esc(c['kirrawatch_port'])}</remoteserverport>
    <remoteserverproto>udp</remoteserverproto>
  </syslog>
  <aliases>
{aliases}  </aliases>{wg}
</opnsense>
"""

def wazuh_compose(c):
    pw = "CHANGE-ME-" + secrets.token_hex(6)
    return f"""# KirraGate optional Wazuh single-node (manager + indexer + dashboard)
# WARNING: needs 4 GB+ RAM (8 GB recommended), fast disk, and tuning.
# Change every CHANGE-ME password before first start. LAN-only; do not
# port-forward the dashboard. Wazuh is optional - KirraWatch covers
# firewall logs for most home/small-office use.
services:
  wazuh-indexer:
    image: wazuh/wazuh-indexer:4.9.2
    environment:
      - OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g
    ulimits: {{memlock: {{soft: -1, hard: -1}}, nofile: {{soft: 65536, hard: 65536}}}}
    volumes: [wazuh-indexer-data:/var/lib/wazuh-indexer]
    ports: ["9200:9200"]
    restart: unless-stopped
  wazuh-manager:
    image: wazuh/wazuh-manager:4.9.2
    environment:
      - INDEXER_URL=https://wazuh-indexer:9200
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD={pw}
    volumes: [wazuh-manager-data:/var/ossec/data]
    ports: ["1514:1514", "1515:1515", "514:514/udp", "55000:55000"]
    depends_on: [wazuh-indexer]
    restart: unless-stopped
  wazuh-dashboard:
    image: wazuh/wazuh-dashboard:4.9.2
    environment:
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD={pw}
      - WAZUH_API_URL=https://wazuh-manager
    ports: ["8443:5601"]
    depends_on: [wazuh-indexer, wazuh-manager]
    restart: unless-stopped
volumes:
  wazuh-indexer-data:
  wazuh-manager-data:
# Dashboard: https://{c['wazuh_host']}:8443  (first start takes minutes)
# Agent install (Debian/Ubuntu), manager = {c['wazuh_host']}:
#   curl -sO https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.9.2-1_amd64.deb
#   sudo WAZUH_MANAGER='{c['wazuh_host']}' dpkg -i ./wazuh-agent_4.9.2-1_amd64.deb
#   sudo systemctl enable --now wazuh-agent
# Agent install (Windows, admin PowerShell): download wazuh-agent MSI from
# packages.wazuh.com, then: msiexec /i wazuh-agent.msi /q WAZUH_MANAGER="{c['wazuh_host']}"
# Syslog: OPNsense/KirraWatch can also forward to {c['wazuh_host']}:514/udp
# (enable the syslog remote input in the manager ossec.conf first).
"""

CSS = """body{font-family:system-ui,sans-serif;margin:0;background:#17102b;color:#f3efff}
header{padding:20px 28px;background:#241547;display:flex;gap:16px;align-items:center}
header img{width:56px;height:56px;border-radius:12px} h1{margin:0} .sub{color:#c9bfff}
main{max-width:980px;margin:0 auto;padding:24px} .card{background:#22153f;border:1px solid #3d2a6e;border-radius:14px;padding:18px;margin:16px 0}
label{display:block;margin:10px 0 4px;color:#c9bfff} input,select{background:#17102b;color:#fff;border:1px solid #55408f;border-radius:8px;padding:8px;width:100%;box-sizing:border-box}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px} @media(max-width:700px){.grid{grid-template-columns:1fr}}
button,.btn{background:#e8b33d;color:#241547;border:0;border-radius:9px;padding:10px 18px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-block}
pre{background:#100a20;padding:14px;border-radius:10px;overflow:auto;white-space:pre-wrap}
.step{color:#e8b33d;font-weight:700} .warn{background:#4a2b12;border:1px solid #a86a1d;padding:12px;border-radius:10px}
table{width:100%;border-collapse:collapse} td,th{padding:8px;border-bottom:1px solid #3d2a6e;text-align:left}"""

def page(title, body):
    return f"""<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>{esc(title)} - KirraGate</title><link rel=icon href=/icon.webp><style>{CSS}</style></head>
<body><header><img src=/icon.webp alt=""><div><h1>KirraGate</h1><div class=sub>Beginner firewall setup for OPNsense</div></div></header>
<main>{body}</main></body></html>"""

def field(name, label, c, typ="text"):
    return f'<div><label>{esc(label)}</label><input type={typ} name={name} value="{esc(c[name])}"></div>'

def check(name, label, c):
    return f'<label><input type=checkbox name={name} value=1 {"checked" if c[name] else ""} style="width:auto"> {esc(label)}</label>'

def wizard_form(c, errors=None):
    err = "".join(f"<p class=warn>{esc(e)}</p>" for e in (errors or []))
    return page("Setup wizard", f"""{err}
<form method=post action=/generate>
<div class=card><p class=step>Step 1 - Name and internet (WAN)</p><div class=grid>
{field('hostname','Firewall name',c)}{field('domain','Local domain',c)}
<div><label>Internet connection</label><select name=wan_type>
<option value=dhcp {'selected' if c['wan_type']=='dhcp' else ''}>Automatic (DHCP) - most homes</option>
<option value=static {'selected' if c['wan_type']=='static' else ''}>Static IP from provider</option></select></div>
{field('wan_ip','Static WAN IP (if static)',c)}{field('wan_gateway','Static WAN gateway (if static)',c)}
</div></div>
<div class=card><p class=step>Step 2 - Home network (LAN) and DHCP</p><div class=grid>
{field('lan_ip','LAN gateway IP',c)}{field('lan_prefix','LAN prefix (24 = typical)',c)}
{field('dhcp_start','DHCP range start',c)}{field('dhcp_end','DHCP range end',c)}
</div></div>
<div class=card><p class=step>Step 3 - Protection</p>
{check('adblock_dns','Ad-blocking DNS (Unbound blocklists)',c)}
<div class=grid>{field('dns_upstream','Upstream DNS',c)}</div>
{check('wireguard','WireGuard VPN - secure remote access home',c)}
<div class=grid>{field('wg_port','WireGuard UDP port',c)}{field('wg_network','WireGuard tunnel network',c)}</div></div>
<div class=card><p class=step>Step 4 - Device groups</p>
{check('group_kids','Kids - filtered, scheduled',c)}
{check('group_iot','IoT - smart devices isolated from computers/NAS',c)}
{check('group_guest','Guest - internet only',c)}</div>
<div class=card><p class=step>Step 5 - Monitoring</p><div class=grid>
{field('kirrawatch_host','KirraWatch host (syslog target)',c)}{field('kirrawatch_port','KirraWatch syslog UDP port',c)}
{field('wazuh_host','Wazuh host (optional, if used)',c)}
</div><p>KirraWatch gives plain-language firewall logs and alerts. Wazuh is optional heavier security monitoring (4 GB+ RAM).</p></div>
<div class=card><p class=step>Step 6 - Review and generate</p>
<p>KirraGate generates a summary, checklist and OPNsense config template. Nothing is applied automatically.</p>
<button type=submit>Generate my setup</button></div></form>
<div class=card><h2>Status</h2><p><a class=btn href=/status>View status page</a></p></div>""")

def result_page(c):
    summ = "\n".join("• " + s for s in summary(c))
    chk = "\n".join(f"{i+1}. {s}" for i, s in enumerate(checklist(c)))
    return page("Your setup", f"""
<div class=card><h2>Your setup in plain language</h2><pre>{esc(summ)}</pre></div>
<div class=card><h2>Checklist</h2><pre>{esc(chk)}</pre></div>
<div class=card><h2>OPNsense config template</h2>
<p class=warn>Review first. Applying via the OPNsense UI with the checklist is safest; a full config restore replaces everything. No passwords/keys included.</p>
<p><a class=btn href="/download/config.xml">Download config.xml template</a></p>
<pre>{esc(opnsense_xml(c))}</pre></div>
<div class=card><h2>KirraWatch integration</h2>
<p>In OPNsense: System &gt; Settings &gt; Logging &gt; Remote. Add target
<b>{esc(c['kirrawatch_host'])}:{esc(c['kirrawatch_port'])}</b> UDP and enable firewall, DHCP and DNS logs.
Then open KirraWatch to see blocked traffic, scans and alerts in plain language.</p></div>
<div class=card><h2>Wazuh (optional)</h2>
<p class=warn>Optional and heavier: needs 4 GB+ RAM (8 GB recommended). Most homes should start with KirraWatch only.</p>
<p><a class=btn href="/download/wazuh-compose.yml">Download Wazuh docker-compose.yml</a></p>
<pre>{esc(wazuh_compose(c))}</pre></div>
<div class=card><h2>Backup</h2><p>Add the OPNsense config export to <b>KirraBackup</b> on a schedule.
If the firewall dies, reinstall OPNsense and restore that one file.</p>
<p><a class=btn href=/>Back to wizard</a></p></div>""")

def status_page(c, demo):
    rows = "".join(f"<tr><td>{a}</td><td>{b}</td><td>{d}</td></tr>" for a, b, d in [
        ("WAN", "DHCP" if c["wan_type"] == "dhcp" else c["wan_ip"], "demo" if demo else "configured"),
        ("LAN", f"{c['lan_ip']}/{c['lan_prefix']}", "gateway + DHCP " + c["dhcp_start"] + "–" + c["dhcp_end"]),
        ("WireGuard", ("UDP " + c["wg_port"]) if c["wireguard"] else "off", c["wg_network"] if c["wireguard"] else "-"),
        ("KirraWatch syslog", f"{c['kirrawatch_host']}:{c['kirrawatch_port']}/udp", "forwarding target"),
        ("Wazuh (optional)", c["wazuh_host"] + ":8443", "dashboard if installed"),
    ])
    return page("Status", f"""<div class=card><h2>Status {'(demo data)' if demo else ''}</h2>
<table><tr><th>Interface / service</th><th>Setting</th><th>Notes</th></tr>{rows}</table>
<p>Live interface state comes from OPNsense itself; KirraGate v1 shows the configured plan.</p>
<p><a class=btn href=/>Setup wizard</a></p></div>""")

def parse_form(body):
    q = parse_qs(body.decode())
    c = dict(DEFAULTS)
    for k in c:
        if isinstance(DEFAULTS[k], bool):
            c[k] = q.get(k, ["0"])[0] == "1"
        elif k in q:
            c[k] = q[k][0].strip()
    return c

class Handler(BaseHTTPRequestHandler):
    demo = False
    config = dict(DEFAULTS)
    def log_message(self, *a): pass
    def send_body(self, body, ctype="text/html; charset=utf-8", code=200, extra=None):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/icon.webp":
            p = os.path.join(BASE, "assets", "icon.webp")
            if os.path.exists(p):
                return self.send_body(open(p, "rb").read(), "image/webp")
            return self.send_body("no icon", code=404)
        if path == "/":
            return self.send_body(wizard_form(self.config))
        if path == "/status":
            return self.send_body(status_page(self.config, self.demo))
        if path == "/download/config.xml":
            return self.send_body(opnsense_xml(self.config), "application/xml",
                extra={"Content-Disposition": "attachment; filename=kirragate-opnsense-config.xml"})
        if path == "/download/wazuh-compose.yml":
            return self.send_body(wazuh_compose(self.config), "text/yaml",
                extra={"Content-Disposition": "attachment; filename=wazuh-compose.yml"})
        if path == "/api/config":
            return self.send_body(json.dumps({"config": self.config, "summary": summary(self.config),
                "checklist": checklist(self.config)}, indent=2), "application/json")
        return self.send_body(page("Not found", "<div class=card>Not found</div>"), code=404)
    def do_POST(self):
        if self.headers.get("X-KirraGate") != "1" and self.headers.get("Referer") is None:
            return self.send_body("cross-site POST blocked", code=403)
        # Browser form posts carry Referer; API clients must send X-KirraGate: 1.
        # A cross-site form cannot set the header, and Referer check below
        # requires same-host when present.
        ref = self.headers.get("Referer", "")
        if ref and urlparse(ref).netloc != self.headers.get("Host", ""):
            return self.send_body("cross-site POST blocked", code=403)
        if urlparse(self.path).path != "/generate":
            return self.send_body("not found", code=404)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        c = parse_form(body)
        errs = validate(c)
        if errs:
            return self.send_body(wizard_form(c, errs), code=400)
        Handler.config = c
        return self.send_body(result_page(c))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--config", default=os.path.join(BASE, "config.json"))
    a = ap.parse_args()
    Handler.demo = a.demo
    if os.path.exists(a.config):
        cfg = dict(DEFAULTS); cfg.update(json.load(open(a.config))); Handler.config = cfg
    print(f"KirraGate on http://0.0.0.0:{a.port}/ {'(demo)' if a.demo else ''}")
    ThreadingHTTPServer(("0.0.0.0", a.port), Handler).serve_forever()

if __name__ == "__main__":
    main()
