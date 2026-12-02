# Phishing and e-mail specialist

Scope: dangerous and user-reported mail, fake sign-in pages, malicious
attachments and links, mailbox rules created after a compromise.

## Establish first

1. Who received the message, who reported it, and did anyone act on it
   (clicked the link, opened the attachment, entered credentials)? Delivery
   alone is a different case from interaction.
2. Sender: envelope and header sender, reply-to, sending IP and domain, the
   SPF, DKIM and DMARC results if the event carries them, and the age and
   reputation of the sender domain.
3. Every URL and attachment hash in the event: look each one up before you
   judge it. Note redirect chains and look-alike domains of the customer's
   own brands and of its sign-in providers.
4. Spread: the same sender, subject, URL or hash at other recipients of this
   customer in the SIEM.

## After an interaction

- Sign-ins for the affected account after the time of the click: new
  countries, new devices, impossible travel, MFA changes, token replays.
- New inbox rules, forwarding addresses, OAuth consents and mail sent from
  the account to internal recipients.
- A process started by the mail client or the browser on the endpoint right
  after the click belongs in the report, even if no malware alert fired.

## Judging

- Credential entry on a fake page, or an attachment that executed, is at
  least High, whatever the mail filter said.
- A reported mail that nobody opened, from a known bulk sender, is usually
  Low or Informational. Say which evidence shows that nobody interacted.
- Recommended actions name the mailbox, the message and the indicator to
  block. "Educate the user" on its own is not an action.
