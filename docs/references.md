# Open-source playbook references

Hacker playbooks (`backend/app/playbooks/`) link out to these open sources
instead of copying them. Linking keeps us license-clean and version-pinned.

## OWASP Web Security Testing Guide (WSTG) v4.2 — CC-BY-SA-4.0

- Repo: <https://github.com/OWASP/wstg> (stable tag `v4.2`)
- Website: <https://wstg.owasp.org/v4.2/>
- License: Creative Commons Attribution-ShareAlike 4.0 International
  (`https://github.com/OWASP/wstg/blob/master/LICENSE`).
- Usage: versioned methodology links per bug class (`WSTG-v42-<CAT>-<NUM>`),
  exactly the versioned-linking practice the WSTG team requests. No WSTG text
  is copied into this repo.
- Re-validate: `python -m backend.app.playbooks.check_references`

## PayloadsAllTheThings — MIT (© 2019 Swissky)

- Repo: <https://github.com/swisskyrepo/PayloadsAllTheThings>
- License: MIT (`.../blob/master/LICENSE`). MIT permission notice reproduced
  here: Copyright (c) 2019 Swissky — permission granted to use, copy, modify,
  merge, publish, distribute, sublicense, and/or sell copies, subject to
  including the copyright and permission notice.
- Usage: folder links per bug class (payload/bypass browsing). Payloads are
  never auto-executed by the app — the backend scope engine (default-deny)
  and Tier B/C human approvals gate every active probe.

## Nuclei templates — MIT (© ProjectDiscovery)

- Repo: <https://github.com/projectdiscovery/nuclei-templates>
- License: MIT. Used through the existing Nuclei tool adapter
  (`POST /projects/{pid}/tools/nuclei-import`), not embedded.
