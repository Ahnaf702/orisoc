"""Demo logs: two quiet weeks in a small company, and one intrusion in the last hours.

The lines have the original vendor formats and go through the normal pipeline, so the demo
also shows that parsing, correlation and threat intelligence work. All addresses and names
come from ranges that are reserved for documentation.

The story: an outside address scans the network, guesses an SSH password on web01, becomes
root, adds an account, uploads data to a known-bad address, tries passwords against the domain
controller, adds a domain administrator and clears the event log.
"""

import json
import random
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import uuid5

from app.services.ingestion import BatchReport
from app.siem.intel import IndicatorInput
from app.siem.pipeline import NAMESPACE, Incoming, Pipeline, Source
from app.siem.schema import COLUMNS
from app.siem.sources import SourceInput

if TYPE_CHECKING:
    from app.api.deps import Services

NAME, TITLE = "soc-demo", "Security demo"
DESCRIPTION = (
    "17 days of logs from Linux, Windows, firewalls, network flows, web servers, AWS and Entra "
    "ID, with an intrusion in the last 5 hours, and 17 assets"
)
APPROXIMATE_EVENTS = 22_000
DAYS, PER_DAY = 3, 5600
# Older days hold fewer events. They tell the behavior analysis what is normal.
HISTORY_DAYS, HISTORY_PER_DAY = 14, 800

ATTACKER, SCANNER, COMMAND_SERVER = "203.0.113.45", "203.0.113.77", "198.51.100.23"
BAD_DOMAIN = "update-cdn.example"
USERS = [
    "alice",
    "rahim",
    "farhana",
    "tanvir",
    "nadia",
    "imran",
    "sadia",
    "kamal",
    "maria",
    "david",
]
SERVERS = {"web01": "10.0.1.10", "app01": "10.0.1.20", "db01": "10.0.1.30"}
PAGES = ["/", "/products", "/cart", "/login", "/api/orders", "/static/app.js", "/contact"]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0)",
          "Mozilla/5.0 (X11; Linux x86_64)"]  # fmt: skip

SOURCES = (
    SourceInput(name="Linux servers", transport="syslog", parser="auto", senders=["10.0.1.0/24"]),
    SourceInput(name="HQ firewall", transport="syslog", parser="fortigate", senders=["10.0.0.1"]),
    SourceInput(name="Edge firewall", transport="syslog", parser="cisco", senders=["10.0.0.2"]),
    SourceInput(name="Core switch", transport="http", parser="flow"),
    SourceInput(name="Windows domain", transport="http", parser="windows"),
    SourceInput(name="AWS CloudTrail", transport="http", parser="aws_cloudtrail"),
    SourceInput(name="Entra ID", transport="http", parser="microsoft_cloud"),
    SourceInput(name="Endpoint protection", transport="syslog", parser="cef", senders=["10.0.0.9"]),
)
INDICATORS = (
    (COMMAND_SERVER, 90, "Demo: command and control server"),
    (BAD_DOMAIN, 85, "Demo: domain used to deliver malware"),
    ("44d88612fea8a8f36de82e1278abb02f", 80, "Demo: hash of the harmless EICAR test file"),
)

Line = tuple[datetime, str, str | dict[str, Any]]


class SocDemo:
    def __init__(self, now: datetime | None = None, seed: int = 11) -> None:
        self.now = (now or datetime.now(UTC)).astimezone(UTC)
        self.rng = random.Random(seed)

    # --- vendor formats ---

    @staticmethod
    def _bsd(t: datetime) -> str:
        return f"{t:%b} {t.day:2d} {t:%H:%M:%S}"

    def _linux(self, t: datetime, host: str, program: str, text: str) -> Line:
        pid = self.rng.randint(900, 32000)
        return t, SERVERS[host], f"<38>{self._bsd(t)} {host} {program}[{pid}]: {text}"

    def _fortigate(self, t: datetime, src: str, dst: str, port: int, action: str, sent: int,
                   received: int, country: str = "Netherlands") -> Line:  # fmt: skip
        policy = "LAN-to-Internet" if action == "accept" else "implicit deny"
        return t, "10.0.0.1", (
            f'<189>date={t:%Y-%m-%d} time={t:%H:%M:%S} devname="FGT-HQ" devid="FG100F0000000001" '
            f'eventtime={int(t.timestamp() * 1000)}000000 tz="+0000" logid="0000000013" '
            f'type="traffic" subtype="forward" level="notice" vd="root" srcip={src} '
            f"srcport={self.rng.randint(20000, 60000)} dstip={dst} dstport={port} proto=6 "
            f'action="{action}" policyname="{policy}" dstcountry="{country}" '
            f"sentbyte={sent} rcvdbyte={received}"
        )  # fmt: skip

    def _asa_deny(self, t: datetime, src: str, dst: str, port: int) -> Line:
        return t, "10.0.0.2", (
            f"<164>{t:%b} {t.day} {t.year} {t:%H:%M:%S} asa-edge : %ASA-4-106023: Deny tcp src "
            f'outside:{src}/{self.rng.randint(20000, 60000)} dst inside:{dst}/{port} by '
            'access-group "outside_in" [0x0, 0x0]'
        )  # fmt: skip

    @staticmethod
    def _windows(
        t: datetime, code: int, data: dict[str, Any], host: str = "DC01.corp.example"
    ) -> Line:
        return t, "", {
            "EventID": code, "ProviderName": "Microsoft-Windows-Security-Auditing",
            "Channel": "Security", "Computer": host, "TimeCreated": t.isoformat(),
            "EventData": data,
        }  # fmt: skip

    def _logon(self, t: datetime, user: str, address: str, ok: bool) -> Line:
        return self._windows(t, 4624 if ok else 4625, {
            "TargetUserName": user, "TargetDomainName": "CORP", "LogonType": "3",
            "IpAddress": address, "IpPort": str(self.rng.randint(49152, 65535)),
        })  # fmt: skip

    def _web(self, t: datetime, src: str, path: str, status: int, agent: str) -> Line:
        return (
            t,
            SERVERS["web01"],
            (
                f"<190>{self._bsd(t)} web01 nginx: {src} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "
                f'"GET {path} HTTP/1.1" {status} {self.rng.randint(150, 40000)} "-" "{agent}"'
            ),
        )

    @staticmethod
    def _aws(t: datetime, name: str, user: dict[str, Any], src: str, **extra: Any) -> Line:
        source = "signin.amazonaws.com" if name == "ConsoleLogin" else "ec2.amazonaws.com"
        return t, "", {
            "eventVersion": "1.09", "eventTime": t.isoformat(), "eventSource": source,
            "eventName": name, "awsRegion": "ap-southeast-1", "sourceIPAddress": src,
            "userAgent": "aws-cli/2.31", "userIdentity": user,
            "recipientAccountId": "111122223333", **extra,
        }  # fmt: skip

    @staticmethod
    def _entra(t: datetime, user: str, src: str, country: str, code: int = 0) -> Line:
        return t, "", {
            "time": t.isoformat(), "category": "SignInLogs", "properties": {
                "createdDateTime": t.isoformat(), "userPrincipalName": f"{user}@corp.example",
                "ipAddress": src, "appDisplayName": "Office 365",
                "status": {"errorCode": code, "failureReason": "" if not code else
                           "Invalid username or password"},
                "location": {"countryOrRegion": country}, "riskLevelDuringSignIn": "none",
            },
        }  # fmt: skip

    # --- ordinary days ---

    def background(self) -> Iterator[Line]:
        start = self.now - timedelta(days=DAYS)
        for _ in range(DAYS * PER_DAY):
            t = start + timedelta(seconds=self.rng.random() * DAYS * 86_400)
            # Fewer events at night; the time zone of the company is UTC+6.
            if not 2 <= t.hour <= 12 and self.rng.random() < 0.6:
                continue
            yield self._ordinary(t)
        for day in range(DAYS + 1):
            for user in USERS:
                t = start + timedelta(days=day, seconds=self.rng.randint(0, 3600))
                if t < self.now - timedelta(hours=6):
                    yield self._entra(t, user, "192.0.2.10", "BD")

    def history(self) -> Iterator[Line]:
        start = self.now - timedelta(days=DAYS + HISTORY_DAYS)
        for _ in range(HISTORY_DAYS * HISTORY_PER_DAY):
            t = start + timedelta(seconds=self.rng.random() * HISTORY_DAYS * 86_400)
            if 2 <= t.hour <= 12 or self.rng.random() < 0.4:
                yield self._ordinary(t)

    def flows(self) -> Iterator[Line]:
        """What the core switch saw: clients talk to servers, and web01 to one more address."""
        start = self.now - timedelta(days=DAYS)
        for _ in range(1500):
            t = start + timedelta(seconds=self.rng.random() * DAYS * 86_400)
            client = f"10.0.5.{20 + self.rng.randrange(len(USERS))}"
            server, port = self.rng.choice([("10.0.1.20", 443), ("10.0.1.30", 5432),
                                            ("10.0.0.5", 53), ("10.0.0.5", 445)])  # fmt: skip
            yield self._flow(t, client, server, port, self.rng.randint(400, 200_000))
        t = self.now - timedelta(hours=3)
        for _ in range(40):  # looks for file shares from the web server
            t += timedelta(seconds=self.rng.uniform(1, 4))
            yield self._flow(t, SERVERS["web01"], f"10.0.5.{self.rng.randint(1, 90)}", 445, 180)

    def _flow(self, t: datetime, src: str, dst: str, port: int, amount: int) -> Line:
        return t, "", {
            "flow_type": "netflow_v9", "src_ip": src, "dst_ip": dst, "dst_port": port,
            "src_port": self.rng.randint(49152, 65535), "protocol": 17 if port == 53 else 6,
            "bytes": amount, "packets": max(1, amount // 900), "end": t.isoformat(),
        }  # fmt: skip

    def _ordinary(self, t: datetime) -> Line:
        rng = self.rng
        user = rng.choice(USERS)
        client = f"10.0.5.{20 + USERS.index(user)}"
        kind = rng.choices(
            [
                "firewall",
                "web",
                "logon",
                "ssh",
                "deny",
                "cron",
                "aws",
                "process",
                "failed",
                "entra",
            ],
            weights=[34, 24, 14, 6, 9, 5, 3, 3, 1, 1],
        )[0]
        if kind == "firewall":
            return self._fortigate(t, client, f"192.0.2.{rng.randint(20, 220)}",
                                   rng.choice([443, 443, 443, 80, 53]), "accept",
                                   rng.randint(500, 90_000), rng.randint(2000, 900_000))  # fmt: skip
        if kind == "web":
            status = rng.choices([200, 304, 404, 500], weights=[86, 8, 5, 1])[0]
            return self._web(t, f"192.0.2.{rng.randint(20, 220)}", rng.choice(PAGES), status,
                             rng.choice(AGENTS))  # fmt: skip
        if kind == "logon":
            return self._logon(t, user, client, ok=True)
        if kind == "failed":
            return self._logon(t, user, client, ok=False)
        if kind == "ssh":
            return self._linux(t, rng.choice(list(SERVERS)), "sshd",
                               f"Accepted publickey for {rng.choice(['deploy', 'alice'])} from "
                               f"10.0.5.20 port {rng.randint(40000, 60000)} ssh2")  # fmt: skip
        if kind == "deny":
            return self._asa_deny(t, f"198.51.100.{rng.randint(100, 250)}", SERVERS["web01"],
                                  rng.choice([22, 23, 445, 3389, 8080]))  # fmt: skip
        if kind == "cron":
            return self._linux(t, rng.choice(list(SERVERS)), "CRON",
                               "pam_unix(cron:session): session opened for user root(uid=0) by "
                               "root(uid=0)")  # fmt: skip
        if kind == "aws":
            return self._aws(t, rng.choice(["DescribeInstances", "ListBuckets", "AssumeRole"]),
                             {"type": "IAMUser", "userName": user}, "192.0.2.10")  # fmt: skip
        if kind == "process":
            return self._windows(t, 4688, {
                "SubjectUserName": user, "SubjectDomainName": "CORP",
                "NewProcessName": rng.choice([r"C:\Program Files\Microsoft Office\WINWORD.EXE",
                                              r"C:\Windows\System32\notepad.exe"]),
                "CommandLine": "", "ParentProcessName": r"C:\Windows\explorer.exe",
            }, host=f"WS-{20 + USERS.index(user):03d}.corp.example")  # fmt: skip
        return self._entra(t, user, "192.0.2.10", "BD")

    # --- the intrusion ---

    def intrusion(self) -> Iterator[Line]:
        rng, t = self.rng, self.now - timedelta(hours=5)
        web, admin = (
            SERVERS["web01"],
            {"SubjectUserName": "svc_backup", "SubjectDomainName": "CORP"},
        )

        for port in rng.sample(range(20, 9000), 60):
            t += timedelta(seconds=rng.uniform(0.5, 3))
            yield self._asa_deny(t, ATTACKER, web, port)

        t += timedelta(minutes=9)
        for _ in range(64):
            t += timedelta(seconds=rng.uniform(2, 6))
            user = rng.choice(["root", "admin", "deploy", "ubuntu", "test"])
            invalid = "" if user in ("root", "deploy") else "invalid user "
            yield self._linux(t, "web01", "sshd", f"Failed password for {invalid}{user} from "
                              f"{ATTACKER} port {rng.randint(30000, 60000)} ssh2")  # fmt: skip
        for _ in range(4):
            t += timedelta(seconds=4)
            yield self._linux(t, "web01", "sshd",
                              f"Failed password for deploy from {ATTACKER} port 50122 ssh2")  # fmt: skip
        t += timedelta(seconds=5)
        yield self._linux(t, "web01", "sshd",
                          f"Accepted password for deploy from {ATTACKER} port 50122 ssh2")  # fmt: skip

        t += timedelta(minutes=2)
        yield self._linux(t, "web01", "sudo", "deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; "
                          "COMMAND=/bin/bash")  # fmt: skip
        t += timedelta(minutes=3)
        yield self._linux(t, "web01", "useradd", "new user: name=support2, UID=1009, GID=1009, "
                          "home=/home/support2, shell=/bin/bash")  # fmt: skip
        t += timedelta(seconds=20)
        yield self._linux(t, "web01", "usermod", "add 'support2' to group 'sudo'")

        for _ in range(26):
            t += timedelta(minutes=1, seconds=rng.randint(0, 40))
            yield self._fortigate(t, web, COMMAND_SERVER, 443, "accept",
                                  rng.randint(45_000_000, 70_000_000), 120_000)  # fmt: skip

        t += timedelta(minutes=6)
        for name in [*USERS, "svc_backup", "svc_sql", "administrator", "guest"]:
            t += timedelta(seconds=rng.uniform(4, 15))
            yield self._logon(t, name, web, ok=False)
        t += timedelta(minutes=1)
        yield self._logon(t, "svc_backup", web, ok=True)

        t += timedelta(minutes=4)
        yield self._windows(t, 4688, {
            **admin, "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA",
            "ParentProcessName": r"C:\Windows\System32\cmd.exe",
        })  # fmt: skip
        t += timedelta(minutes=2)
        yield self._windows(
            t, 4720, {**admin, "TargetUserName": "helpdesk9", "TargetDomainName": "CORP"}
        )
        t += timedelta(seconds=45)
        yield self._windows(t, 4728, {**admin, "MemberName": "CN=helpdesk9,CN=Users,DC=corp,DC=example",
                                      "TargetUserName": "Domain Admins", "TargetSid": "S-1-5-21-1-512"})  # fmt: skip
        t += timedelta(minutes=5)
        yield self._windows(t, 1102, admin)

        t += timedelta(minutes=8)
        yield (
            t,
            "10.0.0.9",
            (
                f"<134>{self._bsd(t)} ksc01 CEF:0|KasperskyLab|SecurityCenter|14.2|GNRL_EV_VIRUS_FOUND|"
                f"Malicious object detected|8|rt={int(t.timestamp() * 1000)} dhost=ws-021 "
                r"suser=CORP\\rahim fname=C:\\Users\\rahim\\Downloads\\invoice.exe act=Quarantined "
                "fileHash=44d88612fea8a8f36de82e1278abb02f"
            ),
        )
        for _ in range(14):
            t += timedelta(seconds=rng.uniform(5, 25))
            path = rng.choice(["/index.php?id=1%20UNION%20SELECT%20password", "/../../etc/passwd",
                               "/.env", "/wp-login.php"])  # fmt: skip
            yield self._web(t, SCANNER, path, 404, "sqlmap/1.8")

        t = self.now - timedelta(minutes=95)
        yield self._entra(t, "alice", ATTACKER, "NL")
        t += timedelta(minutes=12)
        root = {"type": "Root", "accountId": "111122223333"}
        yield self._aws(t, "ConsoleLogin", root, ATTACKER, responseElements={"ConsoleLogin": "Success"},
                        additionalEventData={"MFAUsed": "No"})  # fmt: skip
        t += timedelta(minutes=3)
        yield self._aws(t, "StopLogging", root, ATTACKER, requestParameters={"name": "main-trail"})

    def lines(self) -> list[Line]:
        lines = [*self.background(), *self.intrusion(), *self.history(), *self.flows()]
        return sorted((x for x in lines if x[0] <= self.now), key=lambda x: x[0])


def _source_for(sender: str, payload: str | dict[str, Any]) -> str:
    if isinstance(payload, dict):
        if "eventName" in payload:
            return "AWS CloudTrail"
        if "flow_type" in payload:
            return "Core switch"
        return "Windows domain" if "EventID" in payload else "Entra ID"
    return {"10.0.0.1": "HQ firewall", "10.0.0.2": "Edge firewall",
            "10.0.0.9": "Endpoint protection"}.get(sender, "Linux servers")  # fmt: skip


ASSETS = """name,kind,ip_addresses,os,owner,location,criticality,tags,software,environment
web01,server,10.0.1.10,Ubuntu 24.04,Web team,Dhaka,3,internet;demo,nginx 1.24; openssl 3.0,it
app01,server,10.0.1.20,Ubuntu 24.04,Web team,Dhaka,3,demo,openjdk 21,it
db01,database,10.0.1.30,Ubuntu 24.04,Database team,Dhaka,4,customer data;demo,postgresql 16,it
dc01,server,10.0.0.5,Windows Server 2022,Infrastructure,Dhaka,4,active directory;demo,,it
fgt-hq,network,10.0.0.1,FortiOS 7.4,Infrastructure,Dhaka,3,demo,,it
asa-edge,network,10.0.0.2,Cisco ASA 9.20,Infrastructure,Dhaka,3,demo,,it
plc-line1,ot_controller,10.0.9.11,,Plant,Gazipur,4,demo,,ot
"""
VULNERABILITIES = """asset,cve,title,cvss,exploited,source
web01,CVE-2023-44487,HTTP/2 rapid reset,7.5,true,demo scan
db01,CVE-2024-10979,PostgreSQL environment variables,8.8,false,demo scan
dc01,CVE-2020-1472,Netlogon elevation of privilege,10.0,true,demo scan
"""


def _load_assets(services: "Services", actor: str) -> None:
    stations = "".join(
        f"ws-{20 + i:03d},workstation,10.0.5.{20 + i},Windows 11,{user},Dhaka,2,demo,,it\n"
        for i, user in enumerate(USERS)
    )
    for content, load_them in (
        (ASSETS + stations, services.assets.import_assets),
        (VULNERABILITIES, services.assets.import_vulnerabilities),
    ):
        report = load_them(content, "demo", actor)
        if report.errors:
            raise RuntimeError(f"The demo assets are not valid: {report.errors[0]}")


def load(services: "Services", actor: str) -> BatchReport:
    started = datetime.now(UTC)
    existing = {s.name for s in services.sources.all()}
    for source in SOURCES:
        if source.name not in existing:
            services.sources.create(source, actor)
    services.intel.add([
        IndicatorInput(value=v, source="Demo list", score=s, description=d) for v, s, d in INDICATORS
    ])  # fmt: skip
    _load_assets(services, actor)

    pipeline = Pipeline("demo")
    services.pipeline.refresh(force=True)
    pipeline.indicators = services.pipeline.pipeline.indicators
    sources = {s.name: Source(s.name, s.parser, s.timezone, s.retention_days) for s in SOURCES}
    items = [
        Incoming(payload, t, sender, sources[_source_for(sender, payload)])
        for t, sender, payload in SocDemo(started).lines()
    ]
    key = f"dataset:{NAME}"
    batch_id = uuid5(NAMESPACE, key)
    failed = 0
    for index in range(0, len(items), 5000):
        part_id = uuid5(batch_id, str(index))
        batch = pipeline.process(items[index : index + 5000], part_id)
        failed += batch.failed
        services.db.insert(f"{services.db.analytics}.security_events", batch.rows, COLUMNS,
                           dedup_token=str(part_id), account="ingest")  # fmt: skip
    report = BatchReport(
        batch_id=batch_id, status="completed", origin=key, file_name=NAME, format="generated",
        received=len(items), accepted=len(items), rejected=0, actor_email=actor,
        started_at=started, finished_at=datetime.now(UTC),
        error=f"{failed} lines were not parsed" if failed else "",
    )  # fmt: skip
    services.ingestion.record(report, key)
    return report


def as_text(lines: list[Line]) -> str:
    """One record per line, for trying the intake by hand."""
    return "\n".join(p if isinstance(p, str) else json.dumps(p) for _, _, p in lines)
