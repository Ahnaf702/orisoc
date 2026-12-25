"""Linux: sshd, sudo, su, account tools, PAM, netfilter (UFW, iptables) and auditd."""

from app.siem import patterns
from app.siem.parsers.base import (
    Envelope,
    Parsed,
    Parser,
    Record,
    base,
    key_values,
    parse_time,
    register,
)  # fmt: skip

_SSH_LOGIN = patterns.compile(
    r"^(Accepted|Failed) (\S+) for (invalid user )?(.*?) from (\S+) port (\d+)"
)
_SSH_OTHER = patterns.compile(
    r"^(?:(?:Invalid user|error: maximum authentication attempts exceeded for(?: invalid user)?) "
    r"(?P<u1>.*?) from (?P<a1>\S+)(?: port (?P<p1>\d+))?"
    r"|(?:Connection (?:closed|reset)|Disconnected) (?:by|from) (?:authenticating |invalid )?"
    r"(?:user (?P<u2>\S*) )?(?P<a2>[0-9a-fA-F.:]+) port (?P<p2>\d+))"
)
_SESSION = patterns.compile(
    r"pam_unix\((?P<svc>[^:)]+):session\): session (?P<what>opened|closed) for user "
    r"(?P<user>[^\s(]+)"
)
_PAM_FAIL = patterns.compile(
    r"pam_\w+\((?P<svc>[^:)]+):auth\): authentication failure;.*?(?:rhost=(?P<rhost>\S*))?"
    r"(?:\s+user=(?P<user>\S+))?$"
)
_SUDO = patterns.compile(r"^\s*(\S+) : (.*)$")
_SU = patterns.compile(r"^(FAILED SU )?\(to (\S+)\) (\S+) on ")
_USERADD = patterns.compile(r"^new user: name=([^,\s]+)")
_USERDEL = patterns.compile(r"^delete user '([^']+)'")
_GROUP_ADD = patterns.compile(r"^add '([^']+)' to (?:shadow )?group '([^']+)'")
_GPASSWD = patterns.compile(r"^user (\S+) (added|removed) by (\S+) (?:to|from) group (\S+)")
_PASSWD = patterns.compile(r"password changed for (\S+)")
_NETFILTER = patterns.compile(r"\bIN=\S* .*?\bSRC=\S+ DST=\S+ ")
_NF_PREFIX = patterns.compile(r"^(?:\[\s*[\d.]+\] )?\[?([^\]]{0,60}?)\]? ?IN=")
_PROGRAMS = frozenset({
    "sshd", "sshd-session", "sudo", "su", "useradd", "userdel", "usermod", "groupadd", "gpasswd",
    "passwd", "chpasswd", "systemd", "systemd-logind", "cron", "crond", "kernel", "login", "auditd",
    "audispd", "audisp-syslog", "polkitd", "rsyslogd", "audit",
})  # fmt: skip
# These services write no other record of a logon. sshd, su and sudo do, and count once.
_CONSOLE = frozenset({"login", "gdm-password", "gdm", "lightdm", "sddm", "xrdp-sesman", "vsftpd"})
PRIVILEGED_GROUPS = frozenset({"sudo", "wheel", "root", "admin", "docker", "adm", "shadow"})


@register
class LinuxParser(Parser):
    name, title = "linux", "Linux system and authentication logs"
    vendor, product = "Linux", "Linux"
    sample = (
        "<38>Dec 25 10:15:01 web01 sshd[2211]: Failed password for invalid user admin from "
        "203.0.113.45 port 50122 ssh2"
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        program = env.program.rsplit("/", 1)[-1].lower().split("(", 1)[0]
        return record is None and (
            program in _PROGRAMS or bool(_NETFILTER.search(message))
            or (message.startswith("type=") and "msg=audit(" in message)
        )  # fmt: skip

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        event = base(env, self, message)
        program = env.program.rsplit("/", 1)[-1].lower().split("(", 1)[0]
        event["process"] = program
        if "msg=audit(" in message:
            return self._audit(message, event)
        if _NETFILTER.search(message):
            return self._netfilter(message, event)
        if program.startswith("sshd"):
            self._ssh(message, event)
        elif program == "sudo":
            self._sudo(message, event)
        elif program == "su":
            self._su(message, event)
        else:
            self._accounts(message, event)
        if event["action"] == "other":
            self._pam(message, event)
        return event

    @staticmethod
    def _ssh(message: str, event: Parsed) -> None:
        event["event_code"] = "ssh"
        if match := _SSH_LOGIN.match(message):
            ok = match[1] == "Accepted"
            event.update(
                category="authentication", action="logon", outcome="success" if ok else "failure",
                user=match[4], src_ip=match[5], src_port=match[6], protocol="ssh",
                severity="informational" if ok else "low",
                fields={"auth_method": match[2], "invalid_user": bool(match[3])},
            )  # fmt: skip
        elif match := _SSH_OTHER.match(message):
            event.update(
                category="authentication", user=match["u1"] or match["u2"],
                src_ip=match["a1"] or match["a2"], src_port=match["p1"] or match["p2"],
                protocol="ssh",
            )  # fmt: skip

    @staticmethod
    def _sudo(message: str, event: Parsed) -> None:
        match = _SUDO.match(message)
        if not match or "COMMAND=" not in message:
            return
        parts = {
            key.strip(): value.strip()
            for key, _, value in (p.partition("=") for p in match[2].split(" ; "))
        }
        failed = "incorrect password" in match[2] or "NOT in sudoers" in match[2]
        event.update(
            category="authentication" if failed else "process", action="privilege_use",
            outcome="failure" if failed else "success", user=match[1],
            target_user=parts.get("USER"), command_line=message.split("COMMAND=", 1)[1],
            severity="medium" if failed else "informational", event_code="sudo",
            fields={"working_directory": parts.get("PWD"), "terminal": parts.get("TTY")},
        )  # fmt: skip

    @staticmethod
    def _su(message: str, event: Parsed) -> None:
        if match := _SU.match(message):
            event.update(
                category="authentication", action="privilege_use", event_code="su",
                outcome="failure" if match[1] else "success", target_user=match[2], user=match[3],
                severity="medium" if match[1] else "informational",
            )  # fmt: skip

    @staticmethod
    def _accounts(message: str, event: Parsed) -> None:
        if match := _USERADD.match(message):
            event.update(category="identity", action="account_created", outcome="success",
                         target_user=match[1], severity="low")  # fmt: skip
        elif match := _USERDEL.match(message):
            event.update(category="identity", action="account_deleted", outcome="success",
                         target_user=match[1], severity="low")  # fmt: skip
        elif match := _GROUP_ADD.match(message):
            event.update(
                category="identity", action="group_member_added", outcome="success",
                target_user=match[1], fields={"group": match[2]},
                severity="medium" if match[2] in PRIVILEGED_GROUPS else "low",
            )  # fmt: skip
        elif match := _GPASSWD.match(message):
            event.update(
                category="identity", outcome="success", target_user=match[1], user=match[3],
                action="group_member_added" if match[2] == "added" else "group_member_removed",
                severity="medium" if match[4] in PRIVILEGED_GROUPS else "low",
                fields={"group": match[4]},
            )  # fmt: skip
        elif match := _PASSWD.search(message):
            event.update(category="identity", action="password_changed", outcome="success",
                         target_user=match[1])  # fmt: skip

    @staticmethod
    def _pam(message: str, event: Parsed) -> None:
        if match := _SESSION.search(message):
            opened = "logon" if match["svc"] in _CONSOLE else "other"
            event.update(
                category="authentication", outcome="success", target_user=match["user"],
                user=match["user"] if opened == "logon" else "",
                action="logoff" if match["what"] == "closed" else opened,
                fields={"service": match["svc"], "session": match["what"]},
            )  # fmt: skip
        elif match := _PAM_FAIL.search(message):
            event.update(
                category="authentication", outcome="failure", user=match["user"],
                action="logon" if match["svc"] in _CONSOLE else "other",
                src_ip=match["rhost"], fields={"service": match["svc"]},
            )  # fmt: skip

    @staticmethod
    def _netfilter(message: str, event: Parsed) -> Parsed:
        pairs = key_values(message)
        prefix = (_NF_PREFIX.match(message) or [None, ""])[1] or ""
        denied = bool(patterns.search(r"(?i)block|deny|drop|reject", prefix))
        allowed = bool(patterns.search(r"(?i)allow|accept|audit", prefix))
        event.update(
            category="network", product="netfilter", process="kernel", rule_name=prefix.strip(" :"),
            action="connection_denied" if denied
            else "connection_allowed" if allowed else "other",
            outcome="failure" if denied else "success" if allowed else "unknown",
            src_ip=pairs.get("SRC"), dst_ip=pairs.get("DST"), src_port=pairs.get("SPT"),
            dst_port=pairs.get("DPT"), protocol=pairs.get("PROTO"),
            severity="low" if denied else "informational",
            fields={"interface_in": pairs.get("IN"), "interface_out": pairs.get("OUT")},
        )  # fmt: skip
        return event

    @staticmethod
    def _audit(message: str, event: Parsed) -> Parsed:
        kind = (patterns.search(r"\btype=(\S+)", message) or [None, ""])[1] or ""
        pairs = key_values(message.replace("'", " "))
        if match := patterns.search(r"audit\((\d+\.\d+):(\d+)\)", message):
            event["timestamp"] = parse_time(match[1])
        ok = pairs.get("res", pairs.get("success", "")).lower() in ("success", "yes", "1")
        event.update(
            product="auditd", event_code=kind, outcome="success" if ok else "failure",
            user=pairs.get("acct") or pairs.get("AUID") or pairs.get("UID"),
            src_ip=pairs.get("addr"), process=pairs.get("comm") or pairs.get("exe"),
            process_path=pairs.get("exe"),
            fields={"key": pairs.get("key"), "auid": pairs.get("auid"), "ses": pairs.get("ses")},
        )  # fmt: skip
        if kind in ("USER_LOGIN", "USER_AUTH"):
            event["category"] = "authentication"
            # USER_AUTH comes before USER_LOGIN for the same attempt; count one of them.
            event["action"] = "logon" if kind == "USER_LOGIN" else "other"
        elif kind == "EXECVE":
            arguments = [pairs[f"a{i}"] for i in range(64) if f"a{i}" in pairs]
            event.update(category="process", action="process_start", outcome="success",
                         command_line=" ".join(arguments),
                         process=arguments[0] if arguments else "")  # fmt: skip
        elif kind in ("ADD_USER", "DEL_USER"):
            event.update(category="identity", target_user=pairs.get("id") or pairs.get("acct"),
                         action="account_created" if kind == "ADD_USER" else "account_deleted")  # fmt: skip
        elif kind == "SYSCALL":
            event["category"] = "process"
            event["outcome"] = "success" if ok else "failure"
        elif kind in ("CONFIG_CHANGE", "DAEMON_END"):
            event.update(category="configuration", action="logging_disabled"
                         if kind == "DAEMON_END" else "config_changed", severity="medium")  # fmt: skip
        else:
            event["outcome"] = "success" if ok else "unknown"
        return event
