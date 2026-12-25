# Perch v2 | Cybersecurity portfolio notes

**Project area** · Defensive security, network monitoring, detection engineering

**Tools** · Python, asyncio, TCP/IP, SSH, SQLite, SQL, JavaScript, HTML/CSS, unittest

## Résumé entry

Use wording that reflects your own contribution. Run the lab, inspect the code and practice explaining the rule before presenting the project. Describe any assistance accurately if asked.

**Perch — Low-interaction SSH honeypot** | Python, SQLite, JavaScript

- Built a local SSH honeypot that classifies client greetings and initial key-exchange proposals, then disconnects before authentication.
- Implemented three rolling detection rules, SQLite-backed alert reviews and exportable reports. Validated the system with 38 automated tests, including a Windows OpenSSH integration test.

**Short version**

Developed a Python SSH honeypot with three detection rules, a live alert review dashboard and 38 automated tests.

## Two-minute interview walkthrough

1. **Explain the question.** “How much can I learn from a connection before anyone logs in?”
2. **Show a live event.** Choose Run check in Live. Five local test greetings should produce a burst alert in a fresh session. Explain why the test never reaches authentication.
3. **Show all three rules.** In Demo, select Run demo. Explain that these six events are simulated. The third event shows mixed protocols. The fifth crosses the burst threshold. The sixth completes the malformed-input pattern.
4. **Investigate.** Choose Review alert. Read through the 60-second timeline, add a short note and mark the alert reviewed. Choose Save report and point out the dataset label, review counts and omission of notes.
5. **Explain one limitation.** A reconnecting application can trigger exactly the same rule. The alert tells you where to look. It cannot identify a password attack.

## Questions worth practicing

**Why use asyncio?** Most of the work is waiting for bytes. One event loop can watch several clients while a slow connection waits for its deadline. A long synchronous database write can still delay the loop.

**Why stop before authentication?** The goal is to detect repeated contacts and observe protocol metadata. Ending the session early avoids handling account credentials or exposing a shell.

**What is a rolling window?** Each finished contact looks back 60 seconds from its own timestamp. This catches a burst that crosses a minute boundary. A fixed clock-minute counter could split that burst in two.

**How do you prevent duplicate or conflicting reviews?** Each rule has its own cooldown per source. The dashboard groups simultaneous matches on one event. Review updates check the row revision, so an older tab cannot silently replace a newer review.

**What evidence supports the project?** The automated suite checks the fifth event, cooldown expiry, separate IP addresses, partial packets, parallel local clients, storage, HTTP access controls and an actual local OpenSSH disconnect. The 10,000-row limit is a retention setting. It is not a measured throughput result.

**How would you improve it?** Measure latency under a controlled local workload, then consider a bounded queue for database writes. Compare several thresholds against labeled synthetic cases and document false alerts.

## GitHub profile text

Suggested repository name is `perch-ssh-honeypot`.

> Local SSH honeypot built with Python asyncio and SQLite. Explore pre-login metadata, investigate three types of alerts and export reports from a browser dashboard.

Suggested topics include `python`, `asyncio`, `ssh`, `honeypot`, `sqlite`, `blue-team` and `detection-engineering`.

Only publish source, tests, documentation and synthetic examples. Review your staged files for live databases and exports before sharing. Report the demo as simulated and the OpenSSH test as local.
