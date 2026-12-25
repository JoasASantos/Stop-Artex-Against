# Plan by business type

Do [Phase 0 and Phase 1](README.md) first: they apply to everyone. This page adds what changes with your business. Except where a source is linked, sector advice is this repository's judgement, not a report of attacks.

**Jump to:** [Small business](#small-business) · [Retail and e-commerce](#retail-and-e-commerce) · [Finance](#banks-fintech-and-payments) · [Health](#health) · [Industry and energy](#industry-energy-and-utilities) · [Software and SaaS](#software-and-saas) · [MSP](#msps-and-it-providers) · [Government](#government) · [Education](#education-and-research) · [Telecom and hosting](#telecom-isps-and-hosting) · [Logistics](#logistics-and-transport) · [Professional services](#law-accounting-and-consulting) · [Media, travel and hospitality](#media-travel-and-hospitality) · [AI companies](#companies-that-run-ai) · [Non-profits](#non-profits)

## Small business
- **They want:** email, bank access, your customers' trust.
- **Likely way in:** a website with old plugins, reused passwords, exposed remote desktop.
- **Do first:** hosted email and website with automatic updates; MFA; no remote desktop on the internet; a managed EDR service; two people to approve any payment change.
- **Decoy:** a file named like a password list, containing a honeytoken.
- **Do not:** run your own firewall appliance or server if nobody will patch it.

## Retail and e-commerce
- **They want:** card data, customer accounts, coupons and refunds.
- **Likely way in:** store platform and plugins, admin panel, order APIs. [S-RM](https://www.s-rminform.com/latest-thinking/artex-in-the-wild-lessons-from-responding-to-agentic-ai-attacks) responded to an ARTEX case with card skimmers.
- **Do first:** card entry hosted by the payment provider; integrity monitoring of checkout scripts plus a Content Security Policy; admin panel behind VPN/ZTNA; limits per account on login, coupon and card testing; object-level authorisation on orders.
- **Decoy:** a fake admin login and a fake customer export on the real domain.
- **Watch out:** test blocking rules before peak sales. Never exempt a payment partner by User-Agent; use signatures or mutual TLS.
- **Rules to check:** PCI DSS, privacy law.

## Banks, fintech and payments
- **They want:** transfers, API keys, customer data. [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) reported Storm-3358 using ARTEX against the sector.
- **Likely way in:** mobile and partner APIs, forgotten test environments, vendors.
- **Do first:** mutual TLS and signed requests for partners; authorisation checked per object and per amount; signing keys in an HSM; transaction limits that hold even with a valid session; production payment systems unreachable from the web tier.
- **Decoy:** decoy accounts and API keys whose use freezes the session.
- **Watch out:** automatic containment must not stop clearing or settlement. Agree the kill switches with operations.
- **Rules to check:** PCI DSS, DORA (EU), your central bank's cybersecurity rules.

## Health
- **They want:** patient records, and the pressure of stopping care.
- **Likely way in:** patient portals, imaging and lab systems, vendor remote access, old devices.
- **Do first:** medical devices on their own segment with no internet; vendor access just in time and recorded; portal with MFA and object-level checks; a paper procedure for running without systems.
- **Decoy:** synthetic patient records nobody has a reason to open.
- **Watch out:** **never auto-isolate a device connected to a patient.** Alert a person instead.
- **Rules to check:** HIPAA (US), GDPR, LGPD, health regulator.

## Industry, energy and utilities
- **They want:** designs, and access that can stop production.
- **Likely way in:** VPN, remote maintenance, engineering workstations, **vendor updates**: Microsoft reported a compromised diagnostic-software updater in December (indicators `zz9911*` in the [IOC playbook](ioc-playbook.md)).
- **Do first:** a DMZ between IT and OT with no direct route; one-way data flow where possible; vendor updates tested offline and hash-checked; offline copies of controller logic; manual operation rehearsed.
- **Decoy:** a fake HMI or historian in the DMZ, never in the control network.
- **Watch out:** **no active scanning and no automatic blocking inside OT.** Passive monitoring only.
- **Rules to check:** IEC 62443, NIS2 (EU), sector regulator.

## Software and SaaS
- **They want:** source code, signing keys, your customers through you.
- **Likely way in:** leaked CI tokens, a stolen OAuth app, tenant isolation bugs, source maps.
- **Do first:** short-lived CI credentials; protected branches; signed builds; tenant isolation tested on every release; source maps and API docs out of production; a way to revoke every customer token at once, already tested.
- **Decoy:** a fake key in the repository and in CI variables.
- **Watch out:** tell customers quickly, with indicators they can use.
- **Rules to check:** SOC 2 or ISO 27001 commitments, customer contracts, Cyber Resilience Act (EU).

## MSPs and IT providers
- **They want:** all your customers at once. The [ConnectWise Cloud Backup](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) abuse reached for more than 2,250 tenants.
- **Likely way in:** remote management tools, backup apps, shared admin accounts.
- **Do first:** separate credentials per customer; just-in-time access; phishing-resistant MFA on the remote management console; app permissions cut to the minimum and their secrets rotated; approval by two people for mass actions.
- **Decoy:** a fake customer tenant with alerting credentials.
- **Watch out:** when one customer is hit, assume you are the next step. Prepare the "cut all access" button and tell customers it exists.

## Government
- **They want:** intelligence, citizen data, disruption.
- **Likely way in:** old public portals, many small agencies, suppliers.
- **Do first:** a central inventory of public sites; retire abandoned ones; shared WAF, identity and monitoring for small agencies; phishing-resistant MFA; a contact at the national CERT.
- **Decoy:** decoy documents and accounts, with legal approval.
- **Watch out:** citizen services need an offline alternative. Preserve evidence for the police.

## Education and research
- **They want:** research, personal data, computing power, free infrastructure to attack others.
- **Likely way in:** hundreds of sites run by departments, student accounts, shared clusters.
- **Do first:** a register of sites with an owner, and removal of orphans; MFA for staff **and** students; research networks separated from administration; limits on cluster and AI keys.
- **Decoy:** honeytokens in shared folders and notebooks.
- **Watch out:** security courses may run these tools legitimately. Give them an isolated lab and a register.

## Telecom, ISPs and hosting
- **They want:** traffic, metadata, a position inside other networks.
- **Likely way in:** management interfaces of network devices, support portals, customer panels.
- **Do first:** out-of-band management network; device configurations compared daily with a known-good copy; support tools with least privilege and approval for sensitive lookups; abuse desk able to act on ARTEX consoles in your own ranges (`tools/console_finder.py`).
- **Decoy:** a fake router login on the management network.
- **Watch out:** you may be hosting the attacker as well as defending against them.

## Logistics and transport
- **They want:** disruption, cargo data, customs credentials.
- **Likely way in:** partner APIs and EDI, tracking portals, devices in vehicles and warehouses.
- **Do first:** a separate key per partner, with limits; tracking numbers that cannot be guessed; warehouse and vehicle systems on their own segment; manual dispatch rehearsed.
- **Decoy:** a fake shipment that alerts when queried.

## Law, accounting and consulting
- **They want:** your clients' secrets, before a deal or a trial.
- **Likely way in:** email, document sharing, a partner's laptop.
- **Do first:** phishing-resistant MFA; external sharing off by default with expiring links; access per matter, not firm-wide; alert on mass download.
- **Decoy:** a fake confidential matter folder.
- **Watch out:** agree with clients in advance how and when you notify them.

## Media, travel and hospitality
- **They want:** loyalty points, bookings, guest data, your audience.
- **Likely way in:** booking engines, loyalty logins, content management, ad and tag scripts.
- **Do first:** limits per account and device; step-up authentication to redeem points; content publishing behind SSO; card data with the payment provider; guest Wi-Fi fully separate.
- **Decoy:** a fake high-value loyalty account.

## Companies that run AI
- **They want:** LLM keys to pay for their own attacks, model access, and your agents' permissions.
- **Likely way in:** exposed gateways and notebooks, leaked keys, content your agent reads.
- **Do first:** gateways off the internet; budget, owner and expiry per key; log tool names and run `tools/llm_gateway_hunt.py`; internal agents with least privilege, no secrets in context, human approval for irreversible actions.
- **Decoy:** a fake LLM key that alerts, in a public-looking place.
- **Watch out:** an ordinary prompt can hide an attack platform behind a customer account. Have an abuse process.

## Non-profits
- **They want:** donor data, the identity of people you protect.
- **Do first:** the [near-zero budget list](README.md#5-if-the-budget-is-close-to-zero); use non-profit programmes from cloud and security vendors; keep as little sensitive data as you can.
- **Watch out:** if you protect people at risk, treat their location and identity as your most critical asset.

## Not on the list?

Answer four questions and you have your plan:

1. What would stop the business tomorrow, or hurt people? Protect that first.
2. Who can reach it, including vendors and machines? Cut that list.
3. What must **never** be blocked automatically? Write the exception now.
4. Which regulator, client or partner must be told, and by when?
