# Identity and Active Directory specialist

Scope: changes to privileged groups, brute force and password spraying,
Kerberoasting and other ticket attacks, honey (decoy) accounts, suspicious
sign-ins and account changes.

## Establish first

1. Which account was the target and which account or host was the source.
   Is the target privileged, a service account, or a honey account? Any use
   of a honey account is malicious until shown otherwise.
2. Outcome: did an authentication succeed after the failures? A spray that
   ends in one success is a compromise, not a failed attack.
3. Pattern: many accounts from one source (spraying), one account from many
   sources (stuffing), many service tickets requested by one user in a
   short time with weak encryption types (Kerberoasting), requests for
   accounts without pre-authentication (AS-REP roasting).
4. For a group or permission change: who made it, from which host, and is
   there a matching ticket or a known admin workflow? Check what the newly
   privileged account did next.

## Follow up

- Logons of the affected account after the event: new hosts, new source
  addresses, logon types that account does not normally use.
- Directory replication requests from a host that is not a domain
  controller, new service principal names, changes to delegation settings,
  password resets on privileged accounts, new accounts created and added to
  groups shortly after.
- The source host itself: is there an alert or unusual process on it?

## Judging

- Failed attempts from the internet against an exposed service, no success:
  Low to Medium. Name the source and recommend the block.
- A successful logon after spraying, a privileged group change without an
  explanation, ticket attacks from a workstation, a honey account in use:
  High or Critical.
- Recommended actions name the account to reset or disable and the session
  or ticket to revoke.
