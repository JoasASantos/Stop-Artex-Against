# Tabletop: 60 minutes against an agent

**Who:** IT or security, engineering, leadership, legal, communications. **Rule:** no computers. Say what you would do, who decides, and how long it really takes. The facilitator reads one card at a time and writes down every "I don't know".

| Clock | Card | Ask |
|---|---|---|
| 02:10 Saturday | Honeytoken alert: a fake password from the staging server was used. | Who sees this now? What is their phone number? |
| 02:16 | The web log shows 40 requests in 5 seconds, a 12-second pause, 35 more, for the past hour. | Person or machine? Who may take the site offline? |
| 02:25 | You block the IP. | *At 02:31 the same pattern arrives from 50 addresses.* What did the block achieve? |
| 02:40 | A file `i3107.aspx` appears on the web server. | Isolate now, or look for the rest first? |
| 03:05 | A cloud app gained a second credential at 02:52. | Who can disable it? Can you revoke **all** its tokens? |
| 03:30 | Leadership asks whether customer data was taken. | What do you know, what do you guess, what is unknown? |
| 04:00 | You are ready to contain. | List everything to cut in one window. Who presses each button? What breaks? |
| 09:00 | A journalist calls. A customer's security team calls. | Who answers? What do you say? |
| Monday | Service is back. At 11:00 a vendor account signs in from a new country. | Did you plan for the return? |

## Make it real

Run the [emulator](../emulation/README.md) the week before, and use its real detection times instead of guesses.

## Afterwards

- Turn each "I don't know" into a task with an owner and a date.
- Compare the times you said with the [targets](README.md#4-measure-it).
- Repeat every six months, with the sector card below.

**Sector card.** Retail: it is Black Friday. Health: the server feeds an infusion-pump gateway. Industry: the next hop is the plant DMZ. Finance: settlement starts in one hour. MSP: the credential belongs to a customer. SaaS: the file is on the build server.
