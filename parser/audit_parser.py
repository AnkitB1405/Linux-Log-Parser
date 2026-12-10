"""
Linux audit daemon logs — where post-exploitation is actually visible.

The AIT evaluation is the reason this exists. Thirty-seven of its forty missed
attack steps are webshell commands — `id`, `whoami`, `netstat`, `cat
/etc/passwd` — and none are detectable from web logs: the attacker drives a
legitimate application endpoint from a legitimate user's address, and the
command lives in a POST body Apache never records.

Those commands run as processes, and auditd records every execve.

STRUCTURALLY DIFFERENT FROM EVERY OTHER PARSER HERE

One audit event spans several lines, joined by the `msg=audit(epoch:serial)`
key:

    type=SYSCALL   msg=audit(1582934417.952:876201): syscall=59 ... comm="sh"
    type=EXECVE    msg=audit(1582934417.952:876201): argc=2 a0="id" a1="-u"
    type=PATH      msg=audit(1582934417.952:876201): name="/usr/bin/id" ...
    type=PROCTITLE msg=audit(1582934417.952:876201): proctitle=2F62696E2F7368...

So the usual `identify_event(line)` contract cannot work. `group_records()`
assembles the lines of one event first, and `identify_event()` then takes that
whole group as one string — text in, event out, same as everywhere else, just a
larger piece of text.
"""

import binascii
import re
from datetime import datetime

from parser.envelope import key_values
from parser.event_schema import create_event

LOG_SOURCE = "audit"

# Every record of one event carries the same (epoch, serial) pair.
STAMP = re.compile(r"msg=audit\((?P<epoch>\d+\.\d+):(?P<serial>\d+)\)")

RECORD_TYPE = re.compile(r"^type=(?P<type>\w+)")

# EXECVE lists the real argv: a0="id" a1="-u". PROCTITLE carries the same thing
# as one blob, hex-encoded when it holds anything awkward and quoted when it
# does not — both forms appear in the same file.
#
# An individual EXECVE argument is encoded the same two ways, and reading only
# the quoted form dropped every argument containing a space or a quote. That is
# not a cosmetic loss: measured on a benign AIT day, all six www-data `sh -c`
# calls carry their whole command line in one hex-encoded a2, so the payload a
# webshell delivers was the exact thing being discarded.
#
# Anchored to the EXECVE line only. SYSCALL's own a0..a3 are hex addresses, so
# a hex-tolerant pattern run over the whole group reads register values as argv.
EXECVE_ARG = re.compile(
    r'\ba(?P<n>\d+)=(?:"(?P<quoted>[^"]*)"|(?P<hex>[0-9A-Fa-f]+))(?=\s|$)')
PROCTITLE = re.compile(r"proctitle=(?:\"(?P<quoted>[^\"]*)\"|(?P<hex>[0-9A-Fa-f]+))")

# PATH records, one per item. auditd splits a file being created across TWO of
# them — the parent directory and the new name — and the new name is relative
# whenever the program passed a relative one.
PATH_ITEM = re.compile(
    r'^type=PATH[^\n]*\bitem=(?P<item>\d+)[^\n]*\bname="(?P<name>[^"]*)"'
    r'(?:[^\n]*\bnametype=(?P<nametype>\w+))?', re.M)

# Only the syscalls worth building events from. The sample is 283,633 SYSCALL
# records for 1,067 executions — reading everything would bury the signal.
EXECVE = 59
OPEN_SYSCALLS = {2, 257}        # open, openat

# Syscalls that change a file outright, so the open flags need not be read.
# write, writev, rename, mkdir, rmdir, unlink, chmod, fchmod, chown, fchown,
# unlinkat, renameat, renameat2, linkat, symlinkat.
WRITE_SYSCALLS = {1, 20, 82, 83, 84, 87, 90, 91, 92, 93, 263, 264, 265, 266, 316}

# open(2)/openat(2) flags that mean the caller intends to modify the file:
# O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND. Read-only opens in the AIT
# corpus come through as a1=0 or a1=80000 (O_CLOEXEC); the nightly shadow
# backup's destination open is a1=c1 (O_WRONLY|O_CREAT|O_EXCL).
WRITE_FLAGS = 0o1 | 0o2 | 0o100 | 0o1000 | 0o2000

# Which syscall argument carries those flags. open(2) takes them second,
# openat(2) third.
FLAG_ARGUMENT = {2: "a1", 257: "a2"}

# File opens are 94% of auditd's output — 81,053 of them for 1,067 executions
# in the sample, nearly all library loads and config reads. Emitting them
# wholesale buries the signal, so only opens of files that matter become
# events. Same reasoning as the Docker attribute allowlist.
WATCHED_PATHS = (
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/passwd", "/etc/group",
    "authorized_keys", "id_rsa", "id_ed25519", "/root/.ssh",
    "/etc/ssh/sshd_config", "/etc/crontab",
    ".aws/credentials", ".kube/config", "/etc/ld.so.preload",
    # "/etc/cron." and "/var/spool/cron" were here and are deliberately gone
    # from the READ side: run-parts opens every /etc/cron.daily script on
    # schedule, so reading one is cron working normally. They now live in
    # WRITTEN_PATHS below, where the syscall has to say the file was modified.
)

# Paths that are unremarkable to read and alarming to write. Scheduled
# persistence is installed by writing one of these; measured on a benign AIT
# day, 28 PATH records name a cron path and NONE of them is a create or a
# write, so gating on write intent is what makes the rule usable at all.
WRITTEN_PATHS = (
    "/etc/cron.", "/etc/crontab", "/var/spool/cron", "/etc/cron.d",
    "/etc/systemd/system", "/etc/rc.local", "/etc/ld.so.preload",
)

# Basenames of the password store, for recognising a COPY of it rather than a
# read. `cp /etc/shadow x` reads and writes in two separate audit groups, so
# the destination is only ever visible on the write side — this is the filter
# that lets that group through without emitting every create on the host.
# One benign AIT day produces exactly four: Debian's nightly passwd/group/
# shadow/gshadow backup into /var/backups.
CREDENTIAL_NAMES = ("shadow", "gshadow", "passwd", "group", "sudoers",
                    "id_rsa", "id_ed25519", "authorized_keys")

# auditd records numeric ids; resolving them needs the host's passwd file,
# which is not in the log. These are the fixed Debian/Ubuntu assignments that
# matter for this work — anything else stays numeric in `details`.
KNOWN_UIDS = {
    "0": "root",
    "33": "www-data",
    "8": "mail",
    "1": "daemon",
}


def group_records(lines):
    """
    Yield (line_indices, joined_text) per audit event, in first-seen order.

    Records of one event are usually adjacent but not guaranteed to be, so they
    are collected by key rather than by position. The indices come back because
    an evaluation against line-aligned labels has to map a multi-line event to
    the union of its lines' labels.
    """

    groups = {}
    order = []

    for index, line in enumerate(lines):
        stamp = STAMP.search(line)

        if not stamp:
            continue

        key = (stamp["epoch"], stamp["serial"])

        if key not in groups:
            groups[key] = ([], [])
            order.append(key)

        groups[key][0].append(index)
        groups[key][1].append(line.rstrip("\n"))

    for key in order:
        indices, records = groups[key]
        yield indices, "\n".join(records)


def identify_event(record):
    """One assembled audit event to a normalized event, or None."""

    stamp = STAMP.search(record)

    if not stamp:
        return None

    types = set(RECORD_TYPE.match(l)["type"]
                for l in record.splitlines() if RECORD_TYPE.match(l))

    fields = key_values(record)
    timestamp = datetime.fromtimestamp(float(stamp["epoch"]))

    event_type, details = classify(types, fields, record)

    if event_type is None:
        return None

    uid = fields.get("uid")
    details.update({
        "uid": uid,
        # The real group, not the effective one. A process whose uid became 0
        # while its gid stayed behind did not start as root — it was made root
        # by a setuid binary, which is what a privilege-escalation exploit
        # leaves behind.
        "gid": fields.get("gid"),
        "auid": fields.get("auid"),
        "pid": fields.get("pid"),
        "ppid": fields.get("ppid"),
        "comm": strip(fields.get("comm")),
        "exe": strip(fields.get("exe")),
        # PAM fields, shared rather than read per branch. `acct` is the account
        # a record acted ON, as opposed to `uid`, which is the account that
        # acted: without it an authentication event cannot say who was being
        # authenticated as, which is the entire finding when the actor is a
        # daemon. `res` was read by the USER_AUTH branch alone, which left
        # CRED_ACQ with no outcome at all even though the record states one.
        # A SYSCALL record carries neither (it says `success=` and `tty=`), so
        # these three only ever appear on the PAM event types.
        "account": strip(fields.get("acct")),
        "result": strip(fields.get("res")),
        "terminal": strip(fields.get("terminal")),
        "success": fields.get("success"),
        "audit_key": strip(fields.get("key")),
        "record_types": sorted(types),
    })

    return create_event(
        timestamp=timestamp,
        log_source=LOG_SOURCE,
        event_type=event_type,
        host=None,
        username=KNOWN_UIDS.get(uid),
        source_ip=strip(fields.get("addr")) or None,
        details={k: v for k, v in details.items() if v not in (None, "", "(null)")},
    )


def classify(types, fields, record):
    """(event_type, details) for an assembled event, or (None, {}) to skip."""

    syscall = fields.get("syscall")

    if "EXECVE" in types or syscall == str(EXECVE):
        return "process_executed", {
            "argv": argv(record),
            "command": " ".join(argv(record)) or None,
        }

    if "USER_AUTH" in types or "USER_ACCT" in types:
        failed = strip(fields.get("res")) == "failed"
        return ("audit_auth_failure" if failed else "audit_auth_success"), {}

    if "LOGIN" in types:
        return "audit_login", {"session": fields.get("ses")}

    if "CRED_ACQ" in types:
        return "audit_credential_acquired", {}

    # SOCKADDR is deliberately not an event type yet: 4,181 in the sample and
    # roughly 300,000 at full scale, with nothing consuming them. An outbound
    # connection from a web process is a real signal, so add it when a detector
    # wants it rather than before.

    if "PATH" not in types:
        # A bare SYSCALL with nothing else attached is noise: 283,633 of them
        # for 1,067 executions in the sample.
        return None, {}

    items = path_items(record)
    made = destination(items)
    path = first_path(record)

    if modified(fields, items):

        # Reading /etc/cron.daily/apache2 is run-parts doing its job; writing
        # one is how a scheduled backdoor gets installed. Same path, opposite
        # meaning, and only the syscall tells them apart.
        if made and any(watched in made for watched in WRITTEN_PATHS):
            return "audit_cron_write", {"path": made, "wrote": True}

        # The password store being COPIED somewhere, as opposed to read. The
        # destination is the whole point: `cp /etc/shadow /var/backups/` is
        # Debian's nightly job and `cp /etc/shadow /tmp/` is exfiltration.
        if made and basename(made).startswith(CREDENTIAL_NAMES):
            return "audit_credential_copy", {
                "path": made, "destination": made, "wrote": True}

        if path and any(watched in path for watched in WATCHED_PATHS):
            return "audit_sensitive_file", {
                "path": path, "destination": made, "wrote": True}

        return None, {}

    if syscall in {str(s) for s in OPEN_SYSCALLS}:

        if path and any(watched in path for watched in WATCHED_PATHS):
            return "audit_sensitive_file", {"path": path}

        return None, {}

    # A bare SYSCALL with nothing else attached is noise: 283,633 of them for
    # 1,067 executions in the sample.
    return None, {}


def argv(record):
    """
    The command line, preferring EXECVE's real arguments over PROCTITLE.

    PROCTITLE is truncated by the kernel at 4096 bytes and hex-encoded when it
    contains anything awkward; EXECVE lists each argument separately and is
    exact.
    """

    line = next((l for l in record.splitlines()
                 if l.startswith("type=EXECVE")), None)

    if line:
        args = sorted((int(m["n"]), unwrap(m)) for m in EXECVE_ARG.finditer(line))

        if args:
            return [v for _n, v in args]

    found = PROCTITLE.search(record)

    if not found:
        return []

    raw = unwrap(found)

    return [part for part in raw.split("\x00") if part]


def unwrap(match):
    """The quoted form of an auditd value, or its hex form decoded."""

    if match["quoted"] is not None:
        return match["quoted"]

    try:
        return binascii.unhexlify(match["hex"]).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        # Odd-length or truncated hex. Returning the raw digits keeps one
        # malformed record from aborting a whole run.
        return match["hex"]


def path_items(record):
    """Every PATH item of an event, in record order."""

    return [{"item": int(m["item"]), "name": m["name"],
             "nametype": m["nametype"] or ""}
            for m in PATH_ITEM.finditer(record)]


def destination(items):
    """
    Where a write landed, resolved to a full path.

    auditd splits a creation across two PATH items — the parent directory and
    the new name — and the new name is relative whenever the caller passed a
    relative one. Debian's nightly backup runs `cp -p /etc/shadow shadow.bak`
    from /var/backups, so the destination exists ONLY as PARENT + CREATE.
    Keeping the source item alone is what made that job and an exfiltrating
    `cp /etc/shadow /tmp/` indistinguishable.
    """

    made = next((i for i in items
                 if i["nametype"] in ("CREATE", "DELETE")), None)

    if not made:
        return None

    if made["name"].startswith("/"):
        return made["name"]

    parent = next((i["name"] for i in items if i["nametype"] == "PARENT"), None)

    return f"{parent.rstrip('/')}/{made['name']}" if parent else made["name"]


def modified(fields, items):
    """True when the event changed a file rather than read one."""

    if any(i["nametype"] in ("CREATE", "DELETE") for i in items):
        return True

    try:
        syscall = int(fields.get("syscall") or -1)
    except ValueError:
        return False

    if syscall in WRITE_SYSCALLS:
        return True

    argument = FLAG_ARGUMENT.get(syscall)

    if not argument:
        return False

    try:
        # Flags are hex and unprefixed. Safe to read off the whole group here:
        # EXECVE reuses the same aN names for argv, but an open never carries
        # one, and classify() has already returned for the events that do.
        return bool(int(fields.get(argument) or "0", 16) & WRITE_FLAGS)
    except ValueError:
        return False


def first_path(record):
    found = re.search(r'type=PATH[^\n]*\bname="([^"]+)"', record)

    return found.group(1) if found else None


def basename(path):
    return path.rsplit("/", 1)[-1]


def strip(value):
    """
    An auditd value with its quoting removed.

    The single quote matters as much as the double. auditd wraps a PAM record's
    whole payload in `msg='...'`, and `res` is the LAST field inside it on every
    such record — 521 of 521 on a benign AIT day — so the closing quote lands on
    that value and `res=failed'` never equals `"failed"`. Every failed PAM
    authentication in the corpora was therefore classified `audit_auth_success`.
    Stripping it here rather than at the `res` read fixes whichever field happens
    to sit last on a record type nobody has looked at yet.
    """

    return value.strip('"\'') if isinstance(value, str) else value


# --- self-check -------------------------------------------------------------
# `python3 -m parser.audit_parser` from the repo root. Covers the pieces no
# detector exercises directly, each pinning a way this file can go quietly
# wrong rather than loudly.

if __name__ == "__main__":

    # A hex-tolerant argument pattern run over the whole group reads SYSCALL's
    # a0..a3 — which are register values — as argv. Scanning only the EXECVE
    # line is the thing stopping that, and nothing else would notice.
    REGISTERS = (
        'type=SYSCALL msg=audit(1.0:1): syscall=59 a0=55dc892276c8 '
        'a1=55dc89227660 a2=55dc89227688 a3=7f162b0f5750 comm="id"\n'
        'type=EXECVE msg=audit(1.0:1): argc=1 a0="id"'
    )
    assert argv(REGISTERS) == ["id"], argv(REGISTERS)

    # Quoted and hex arguments in one EXECVE, which is how auditd writes any
    # command line holding a space.
    MIXED = ('type=EXECVE msg=audit(1.0:2): argc=3 a0="sh" a1="-c" '
             'a2=2F62696E2F6E657473746174202D6E6175')
    assert argv(MIXED) == ["sh", "-c", "/bin/netstat -nau"], argv(MIXED)

    # Odd-length hex matches the pattern and then fails to decode. It must not
    # abort a run — evaluate.py parses 433,000 lines without a guard.
    assert argv('type=EXECVE msg=audit(1.0:3): argc=1 a0=6C7') == ["6C7"]
    # Non-hex, non-quoted matches nothing at all, which is also survivable.
    assert argv('type=EXECVE msg=audit(1.0:3): argc=1 a0=XYZ') == []

    # PROCTITLE still works, and still loses the argument boundaries — which
    # is why EXECVE is preferred.
    assert argv('type=PROCTITLE msg=audit(1.0:4): proctitle=6C73002D6C') \
        == ["ls", "-l"]

    # --- destination resolution ---
    RELATIVE = [{"item": 0, "name": "/var/backups", "nametype": "PARENT"},
                {"item": 1, "name": "shadow.bak", "nametype": "CREATE"}]
    assert destination(RELATIVE) == "/var/backups/shadow.bak"

    ABSOLUTE = [{"item": 0, "name": "/tmp/", "nametype": "PARENT"},
                {"item": 1, "name": "/tmp/shadow", "nametype": "CREATE"}]
    assert destination(ABSOLUTE) == "/tmp/shadow"

    # A read names one item and creates nothing, so there is no destination.
    assert destination([{"item": 0, "name": "/etc/shadow",
                         "nametype": "NORMAL"}]) is None

    # --- write intent ---
    # Real values from AIT: a1=80000 is O_CLOEXEC (a read), a1=c1 is
    # O_WRONLY|O_CREAT|O_EXCL, a1=0 is a plain read.
    assert not modified({"syscall": "2", "a1": "80000"}, [])
    assert not modified({"syscall": "2", "a1": "0"}, [])
    assert modified({"syscall": "2", "a1": "c1"}, [])
    assert modified({"syscall": "257", "a2": "241"}, [])     # openat, O_WRONLY|O_CREAT
    assert modified({"syscall": "87"}, [])                   # unlink
    assert not modified({"syscall": "59"}, [])               # execve
    # A CREATE item settles it whatever the flags say.
    assert modified({"syscall": "2", "a1": "0"},
                    [{"item": 1, "name": "x", "nametype": "CREATE"}])
    # Junk in the record must not raise.
    assert not modified({"syscall": "nonsense"}, [])
    assert not modified({"syscall": "2", "a1": "zz"}, [])

    # --- PAM records ---
    # Real AIT v2.1 line 2079: the webshell operator su'ing to a real account.
    # Pins the two things a detector needs off it and nothing else provides:
    # the ACTING uid, and the account acted on.
    SU = ("type=USER_AUTH msg=audit(1642511671.635:2441): pid=28816 uid=33 "
          "auid=4294967295 ses=4294967295 msg='op=PAM:authentication "
          'acct="phopkins" exe="/bin/su" hostname=? addr=? '
          "terminal=/dev/pts/1 res=success'")
    su = identify_event(SU)
    assert su["event_type"] == "audit_auth_success", su
    assert su["username"] == "www-data", su          # uid 33 resolved
    assert su["details"]["account"] == "phopkins", su
    assert su["details"]["result"] == "success", su

    # The same record failed. `res` is the last field inside auditd's `msg='...'`
    # wrapper, so without stripping the closing quote this reads `failed'` and
    # every failed PAM authentication in the corpus types as a SUCCESS.
    failed = identify_event(SU.replace("res=success", "res=failed"))
    assert failed["details"]["result"] == "failed", failed
    assert failed["event_type"] == "audit_auth_failure", failed

    print("audit_parser self-check: all assertions passed")
