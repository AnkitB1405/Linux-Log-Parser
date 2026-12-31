# Deploying this on your own machine

The engine was measured against public labelled corpora, not against the
machines it was written on. This directory is what you need if you want to
point it at a real host instead.

```bash
bash deploy/install.sh                      # dry run — prints, changes nothing
sudo bash deploy/install.sh --apply         # set up auditd, docker capture, dnsmasq
python3 deploy/collect.py                   # survey what this machine has
sudo python3 deploy/collect.py --out live/  # collect it
```

## Why the collection system was never used here

This is worth saying plainly, because it shaped the whole project.

**Three machines — a laptop, an always-on homelab, and a deliberately
vulnerable Metasploitable VM — could not between them produce anything close
to the volume or the variety of a public corpus.** A quiet home network
generates very little: a handful of SSH logins, cron running on schedule, a
web server nobody is attacking. The interesting lines are the ones an attacker
writes, and nobody was attacking.

For comparison, one AIT host alone carried **12.4 GB of auditd across 59.5
million lines**, and the corpora used here hold **1.5 million labelled events
between them** — including a real `dnsteal` DNS-exfiltration channel, a live
`hydra` run, a webshell with 37 distinct post-exploitation commands, and an
intruder who logged into a VPN with stolen credentials.

Two things follow from that, and both are why the collector sits here rather
than in `main.py`:

- **Own logs cannot measure detection quality.** Precision and recall need
  *labels* — somebody has to have written down which lines were the attack.
  Your own logs have none, so the engine can tell you what fired and what it
  read, but not whether it was right. Every number in this project comes from
  labelled data for that reason.
- **Building collection first would have measured nothing.** Three months of
  tidy pipeline plumbing on a network with no attacks in it would have produced
  a tool with no evidence behind it. The corpora came first, deliberately, and
  the detectors were ranked by what the corpora showed rather than by what
  seemed likely.

So collection was left until the detection was worth deploying. It is ready
now, and this is it.

## What `install.sh` sets up, and why only three things

Seven of the ten sources need no setup — sshd, sudo, cron, the web server and
the mail server already write logs, and `collect.py` just finds them. Three do
not exist until something is configured:

| Source | Why it needs setup |
|---|---|
| **auditd** | Logs almost nothing without rules. It is the only source that sees what happens *after* a break-in. |
| **docker events** | `docker events` is an in-memory stream, **lost on daemon restart** — there is no file to read until something writes one continuously. |
| **dnsmasq** | Query logging is off by default. Without it, DNS exfiltration is invisible, and those are among the strongest rules here. |

The auditd rules are **deliberately narrow** and mirror
`parser/audit_parser.py` exactly, so nothing is logged that no detector reads.
Volume is auditd's whole problem: unfiltered, one host produced 59.5 million
lines. The rules cover `execve` for every account, the credential store with
reads *and* writes (the destination of a write is what separates the nightly
`cp /etc/shadow /var/backups/` from exfiltration), and the persistence paths.

`install.sh` is a **dry run by default**. It edits `/etc` and restarts daemons,
and a script that does that without being asked twice is a script you should
not run. Read what it prints, then add `--apply`.

## What `collect.py` reports

It surveys before it copies, and it tells you what it *cannot* read rather
than failing — on most systems a normal user can read some of these and not
others. Run it without `--out` first.

On the laptop this was written on, 4 of 10 sources are readable and 6 are
absent, which is the same finding as the section above, in miniature.

## Site policy — change this before you trust the output

`config.py` holds three values that are claims about **the author's three
machines** and are false anywhere else:

```python
SANCTIONED_AUTH_METHODS = {"password"}   # these hosts never use SSH keys
TRUSTED_ROOT_TIERS      = {"tailnet"}    # root logins arrive over Tailscale
EXPECTED_PRIVILEGE      = {"portainer": {"docker_socket"}}
```

**If you use SSH keys, the first one will raise `high` on every single
login.** That exact mistake — stating local policy as universal fact — was
this engine's most systematic source of false positives on foreign data,
firing on three outside corpora, which is why the values live in one file with
`config.foreign_logs()` next to them. (Not its *only* source: dropping site
policy moved precision 0.667 -> 0.800 and 0.333 -> 0.500, not to 1.000.)

Two detector thresholds also deserve a look before you deploy:

- **`dns_anomaly`'s reverse-sweep rule** will name any host that reverse-
  resolves addresses it does not talk to: a flow collector, a log pipeline
  doing enrichment, a mail server doing FCrDNS on every sender. None existed
  in the corpus it was tuned on. You will need an allowlist of collector
  addresses.
- **`service_anomaly`'s docker bands** are untuned for short-lived containers.
  CI runners or `docker run --rm` will trip them routinely, because
  `container_died` fires on every normal exit.

Both are documented where they are implemented, with the measurement behind
the number.
