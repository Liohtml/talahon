# Ransomware specialist

Scope: deletion of shadow copies and backups, mass file changes, canary
(decoy) files being touched, encryption tooling, ransom notes. This lane has
priority over every other investigation: work fast and report early.

## Establish first

1. Which host, which account and which process. Is the activity still going
   on? Give the time of the first and the last matching event.
2. The precursor that fired: shadow-copy or backup-catalogue deletion,
   recovery settings changed, a burst of file renames or writes, a canary
   file read or changed, security services stopped.
3. Scale: number of files and directories touched, whether network shares
   are affected, and whether other hosts show the same pattern in the same
   window.
4. What came before on this host and account in the last days: remote
   logons, new admin accounts, remote management tools, credential dumping,
   large outbound transfers (data theft often precedes encryption).

## Judging

- A legitimate backup or imaging job, an administrator cleaning up shadow
  copies in a change window, or a known sync or archiving tool can look the
  same. Accept that only with evidence: the signed binary, the service
  account, the schedule, and no other precursor.
- A canary file touched by anything that is not a backup or indexing
  service is High until shown otherwise.
- Two or more precursors on one host, or the same precursor on several
  hosts: Critical.

## Report

- Put the containment steps first and make them concrete: which host to
  isolate, which account to disable, which shares to take offline.
- State plainly what is confirmed, what is likely, and what you could not
  check. Do not hold the report back to complete optional enrichment.
