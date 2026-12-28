# Open-source integration candidates
This list is a research shortlist, not a statement that the projects are bundled or endorsed. Recheck upstream status, licence, transitive dependencies, data terms, update signatures and platform support before integration.

| Project | Potential role | Upstream |
|---|---|---|
| YARA-X | File pattern matching | https://github.com/VirusTotal/yara-x |
| Sigma | Portable detection rule format | https://github.com/SigmaHQ/sigma |
| CrowdSec | Reputation / community signals | https://github.com/crowdsecurity/crowdsec |
| MISP | Threat-intelligence exchange | https://github.com/MISP/MISP |
| Suricata | Network IDS/NSM adapter | https://github.com/OISF/suricata |
| osquery | Endpoint inventory and telemetry | https://github.com/osquery/osquery |
| Wazuh | Endpoint monitoring / SIEM integration | https://github.com/wazuh/wazuh |
| ClamAV | File scanning adapter | https://github.com/Cisco-Talos/clamav |

Do not vendor source code until the applicable licence and notice obligations have been reviewed. Prefer documented APIs and isolated adapters.
