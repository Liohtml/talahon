# Specialist briefs

One file per specialist investigation lane: `phishing.md`, `malware.md`,
`ransomware.md`, `identity.md`, `network.md`.

An alert reaches a specialist when CoPilot names its category on
`POST /investigate` (`category`, or a title that starts with a tag such as
`[Phishing]`). Everything else stays with the general investigator. The
specialist follows `AGENT.md` like the general investigator does and reads
its brief first; the brief adds focus, it does not replace the workflow or
the write-back steps.

Edit a brief to match your environment (naming schemes, honey accounts,
canary files, known scanners). Changes apply to the next investigation; no
restart is needed. A missing brief is not an error: the specialist then works
from `AGENT.md` alone.

Which specialists exist and which MCP servers each one is given is set in
`.env` (`COPILOT_SPECIALISTS`, `COPILOT_SPECIALIST_<NAME>_MCP_SERVERS`), see
`docs/COPILOT_INTEGRATION.md`.
