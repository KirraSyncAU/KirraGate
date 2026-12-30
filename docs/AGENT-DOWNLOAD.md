# KirraGate — agent download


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

Concept, idea and project management — Rasel Mahmud (founder). Developers: Ashi and Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
