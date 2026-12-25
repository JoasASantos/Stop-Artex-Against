# Legal notes

Not legal advice. Have counsel approve deception and automatic blocking before you deploy them.

- **Your systems only.** Every tool here reads your logs, scans ranges you own, or answers whoever comes to you.
- **No hack-back.** Decoys that run code on the visitor's machine, or fill its disk or memory, can be a crime even when aimed at an attacker. US law (18 U.S.C. 1030) has no self-defence exemption, and the machine is often another victim's. This repository catalogues such projects and ships none.
- **Privacy.** Decoy and web logs hold IP addresses, which can be personal data (GDPR, LGPD). Set a purpose, retention and access. `decoy_server.py` stores a hash of submitted passwords, not the password.
- **Sending data to an AI provider** is a disclosure. Check contract, region and retention.
- **Authorised testers use ARTEX too.** Confirm through a channel you already have, never through a header.
