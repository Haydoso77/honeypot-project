# SSH Honeypot Project

## Intro

I ran an SSH honeypot exposed to the open internet for 17 days and recorded 39,166 sessions from automated attackers. A honeypot is a deliberately exposed system that imitates a real machine and logs everything anyone does once they connect.

I built this to see what actually happens to a public IP when nothing is protecting it, and to get hands-on with the kind of log analysis a SOC role involves. Running it is only half the work, so I also wrote a Python analyser to turn the raw logs into findings.

This writeup covers the setup, how the system was kept isolated, the analyser and its classification rules, what the data showed, and the limits of what it can prove.

## Setup and method

The honeypot ran on an Ubuntu 24.04 virtual machine in Microsoft Azure, collecting from 26 June to 12 July 2026.

I hardened the VM first so SSH would only accept key-based authentication. The next problem was that Cowrie, the honeypot software, needs port 22 for inbound connections, so my own management SSH had to move to port 2222. I added an inbound rule on the Azure portal and confirmed the matching Network Security Group rule on the VM.

That is where the setup stalled. Changes to `sshd_config` were not taking effect, and I kept getting connection refused even with port 2222 set to listen. I checked the config with `grep -i port /etc/ssh/sshd_config`, which only turned up a syntax error that changed nothing. Running `systemctl status ssh` gave me the answer: Ubuntu 24.04 uses socket-based activation for SSH, so `sshd_config` was not controlling the listening port at all. The port was hardcoded in `ssh.socket`. Editing that file to listen on 2222 fixed it immediately.

With management SSH moved, I removed the port 22 rule for my own access, installed Cowrie, gave it a dedicated unprivileged user, and bound it to port 22. Cowrie initially failed to start because of a duplicate endpoint entry with the wrong IP in `cowrie.cfg`. Once that was corrected and authbind was allocated properly, it started cleanly and I confirmed it was reachable from an external SSH client.

Cowrie presents an emulated Linux filesystem to anyone who connects. It accepts almost any password for common usernames, lets the attacker into a fake shell, and writes every event to a structured JSON log. These logs are what the analyser later processed.

Only the SSH listener was enabled. Cowrie also supports Telnet, but it is disabled by default and I left it that way, so every session recorded here arrived over SSH on port 22.

## Isolation and safety

Deliberately inviting attackers onto a machine only makes sense if that machine cannot reach anything that matters. The containment measures were:

- The honeypot ran on a cloud VM in Azure, not on my home network, so nothing on my own LAN was ever in scope.
- Inbound traffic was restricted through the Azure Network Security Group, with only the honeypot port and my management port open.
- My own SSH access ran on port 2222 with key-based authentication only, separate from the port attackers reached.
- Cowrie ran as its own unprivileged user rather than root, using authbind to bind to port 22 without elevated privileges.
- Attackers only ever interacted with Cowrie's emulated filesystem. No real services, files or credentials were exposed, and no command they ran executed on the underlying host.
- The VM was destroyed once collection and analysis finished.

## The analyser

The analyser is a Python script that turns the raw Cowrie logs into the five findings below. It takes a directory, reads every log file in it, groups the events into sessions, and prints a report to the terminal.

Full source in `analyser.py`; complete output in `analyser_output.txt`. A sanitised extract of the raw logs is in `logs/sample.json`.

Cowrie writes its logs in JSON Lines format, where each line is a separate JSON object representing one event such as a connection, a login attempt or a command. Because Cowrie rotates its logs daily, the data was spread across multiple files. Any line that could not be parsed, such as one cut off during rotation, is skipped rather than stopping the run. In practice all 419,564 non-empty lines across the 18 log files parsed cleanly, so no events were dropped from this dataset.

A single event says very little on its own, so events are grouped by the session ID Cowrie assigns to each connection. That lets each session's full sequence of activity be judged as a whole, and every classification below works at session level rather than event level. The dataset came to 419,564 events across 39,166 sessions.

### Classification rules

Each session gets exactly one label. Because a session can match several rules at once, for example a proxy abuse session that also contains a successful login, the checks run most specific first and the first match wins.

| Label | Condition | Inferred intent |
| --- | --- | --- |
| `proxy_abuse` | Session contains a direct-tcpip forwarding request | Botnet relay or proxy tunnelling |
| `dropper_attempt` | Session contains a file transfer event | Malware deployment |
| `shell_probe` | Login succeeded, plus commands beyond `uname` | Payload delivery or manual recon |
| `credential_scan` | Login succeeded, no further meaningful activity | Automated credential harvesting |
| `failed_auth` | Login attempted, never succeeded | Failed brute force |
| `no_auth` | Connected, never attempted a login | Banner grabbing or port scanning |

`uname` is excluded from the shell probe test because nearly every bot runs it as a fingerprinting check immediately after login, so its presence says nothing about intent.

Two other design decisions are worth stating. Connection counts per IP only count `cowrie.session.connect` events, because counting every event would let one talkative session inflate an IP's total. And recurring IPs are measured by how many separate days they appeared on rather than raw hit count, since an IP hitting 500 times in an hour is a scanner while one returning across a week is more deliberate.

I defined the five analysis questions and the classification rules, then used AI assistance to build the implementation, which I reviewed, tested and corrected against the real logs.

## Findings

Over 17 days the honeypot recorded 39,166 sessions, of which 76.4% got far enough to execute commands. Almost all of this traffic was automated.

One caveat has to come first. Cowrie's default configuration accepts almost any password for common usernames, so the high login success rate below reflects how the honeypot is designed rather than attacker skill. The credential figures show what Cowrie accepted, not the full set of credentials attempted.

### How far sessions got

| Stage | Sessions | % of total |
| --- | --- | --- |
| Connected | 39,166 | 100% |
| Attempted a login | 36,108 | 92.2% |
| Logged in successfully | 35,744 | 91.3% |
| Executed commands | 29,926 | 76.4% |

Only 364 sessions (0.9%) attempted a login and failed. Read against the caveat above, the meaningful number here is the 7.8% that connected and never tried to authenticate at all, which is consistent with banner grabbing and port scanning rather than intrusion attempts.

### What attackers did

| Classification | Inferred intent | Sessions | % |
| --- | --- | --- | --- |
| `credential_scan` | Automated credential harvesting | 24,329 | 62.1% |
| `shell_probe` | Payload delivery or manual recon | 6,505 | 16.6% |
| `proxy_abuse` | Botnet relay or proxy tunnelling | 4,824 | 12.3% |
| `no_auth` | Banner grabbing or port scanning | 3,058 | 7.8% |
| `failed_auth` | Failed brute force | 364 | 0.9% |
| `dropper_attempt` | Malware deployment | 86 | 0.2% |

The large majority of traffic logged in, confirmed the credentials worked, and left. That is credential harvesting: the goal is building a list of working logins to sell or reuse, not doing anything with the machine there and then.

A typical proxy abuse session lasted two seconds end to end. An attacker logged in as admin and immediately tried to tunnel TLS traffic out to 1.1.1.1 on port 443. Cowrie refused the forward and the session dropped straight after. The speed and the instant disconnect on failure mark it as scripted: it was checking whether the server could be used as a relay for outbound traffic, which is a common step in building botnet infrastructure or bypassing egress filtering.

### Repeat visitors

Of 1,843 unique source IPs, 516 (28.0%) returned across more than one day. Three patterns stood out.

**Volume and persistence are inversely related.** The highest-volume IPs, at over 2,000 connections each, only appeared on three days. The most persistent IPs, appearing on 15 of the 17 days, sat between 250 and 400 connections. Raw hit count and genuine persistence measure different behaviours, which is why the analyser tracks unique days rather than totals.

**Connection counts cluster on exact multiples.** Several unrelated IPs landed on identical or exactly proportional totals:

| Connections | Source IPs |
| --- | --- |
| 762 | 91.92.42.34 |
| 1,524 (2 × 762) | 155.103.69.40, 91.92.40.124, 91.92.42.7 |
| 2,286 (3 × 762) | 45.153.34.167, 91.92.40.200 |

496 connections also appeared twice across different IPs. Five separate addresses hitting exact multiples of the same figure is not coincidence, and points to the same tooling running a fixed job size, repeated across a pool of hosts.

**Repeat offenders cluster by subnet.** The multi-day IPs grouped heavily into the same /24 ranges, including 91.92.40.x, 195.178.110.x, 2.57.121.x and 2.57.122.x, 65.20.x, 205.210.31.x, 45.148.10.x, 174.75.211.x and 70.166.167.x. This suggests a smaller number of operators rotating through IP pools rather than many independent attackers. Practically, it means blocking individual addresses achieves very little, and blocking at subnet or ASN level is the control that would actually work.

### Credentials

The most common accepted pairs were the obvious ones: admin/admin at 600 uses, support/support at 393, then a long run of root combinations such as root/12345, root/1234 and root/password.

The more interesting figure is the distribution. The top 20 pairs together account for roughly 3,169 of 35,744 successful logins, which means about 91% of successful logins used credentials outside the top 20, and admin/admin alone accounts for only 1.7%. Attackers are not hammering a short list of defaults. They are spraying very large wordlists, which is why a password that merely avoids the obvious defaults is not enough on its own.

No session resulted in actual compromise, since everything attackers interacted with was emulated.

## Limitations

The figures above come with real caveats, and several of them are methodological rather than just "more data would help".

- **Login success is inflated by design.** Cowrie's default credential handling accepts almost anything for common usernames, so the 91.3% success rate measures the honeypot's permissiveness, not attacker capability.
- **Chained commands can be misclassified.** Bots often send several commands on one line, such as `uname -a; wget ...`. The classifier checks whether the input starts with `uname`, so a session like that is counted as a credential scan when it was really a shell probe. The shell probe figure is therefore conservative.
- **Funnel and classification counts are not directly comparable.** The `commands_executed` stage counts any command including `uname`, while `shell_probe` deliberately excludes it, so the two numbers measure different things.
- **Dates are counted in UTC**, not local time, so the day boundaries used for recurring IP analysis do not line up with an Australian day.
- **Single sensor, single region, low interaction.** One VM in one Azure region for 17 days, running an emulated shell. A longer window, several sensors in different regions, or a high interaction honeypot would each surface behaviour this setup cannot see.
- **Attribution is limited to source IP.** Nothing here establishes who was behind the traffic, and the subnet clustering is an inference from address ranges rather than confirmed attribution.

## Conclusion

An unremarkable cloud VM with no reputation, no DNS record and nothing of value on it drew 39,166 automated sessions in 17 days. Exposure alone is enough. There is no threshold of being interesting that a machine has to cross before it starts getting scanned.

The two findings I would carry into a real environment are that attackers spray enormous credential lists rather than a short list of defaults, so password policy alone is a weak control next to key-based authentication, and that repeat offenders cluster into shared subnets, so per-IP blocking is close to useless where subnet or ASN blocking would meaningfully cut the traffic.

If I ran this again I would collect for a month rather than 17 days, expose more than one service so the classification has more to work with, fix the chained command parsing before collection rather than after, and feed the logs into a SIEM so detection rules could be written and tested against live traffic instead of analysed in a batch at the end.
