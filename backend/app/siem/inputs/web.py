"""Web APIs and search engines.

HttpInput is the universal connector: any API that answers with JSON can be read by describing it.
The catalog of integrations holds ready descriptions for many products."""

import base64
import hashlib
import json
import logging
import ssl
import tempfile
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Self
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509
from pydantic import Field, field_validator, model_validator

from app.siem import json_path
from app.siem.custom import NAME, Condition, CustomParserDefinition
from app.siem.inputs.base import (
    Common,
    Fetched,
    Input,
    InputError,
    Records,
    SecretName,
    Setup,
    Url,
    register,
)
from app.siem.parsers.base import parse_time

logger = logging.getLogger("inputs")

MAX_ANSWER = 50_000_000
MAX_WAIT = 60.0
_PLACEHOLDERS = ("{since}", "{until}", "{cursor}", "{page}", "{offset}")


class HttpBase(Input):
    """Shared by everything that asks a web server."""

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._own: httpx.Client | None = None

    @property
    def _client(self) -> httpx.Client:
        """The shared client, or one with the certificates of this input: an authority to trust,
        and a certificate that says who we are."""
        name, own = getattr(self.s, "ca_file", ""), getattr(self.s, "client_cert_file", "")
        if not name and not own:
            return self.setup.client
        if self._own is None:
            try:
                context = ssl.create_default_context(
                    cadata=self.setup.secret(name) if name else None
                )
            except ssl.SSLError as exc:
                raise InputError(f"{name} holds no certificate in PEM format.", "config") from exc
            if own:
                _identify(context, own, self.setup.secret(own),
                          self.setup.secret(self.s.client_key_file))  # fmt: skip
            self._own = httpx.Client(timeout=30, follow_redirects=False, verify=context)
        return self._own

    def close(self) -> None:
        if self._own is not None:
            self._own.close()
            self._own = None

    def _headers(self) -> dict[str, str]:
        name = getattr(self.s, "auth_header", "")
        secret = self.setup.secret(getattr(self.s, "auth_file", ""))
        return {name: secret} if name and secret else {}

    def _call(self, method: str, url: str, **more: Any) -> httpx.Response:
        headers = {**self._headers(), **more.pop("headers", {})}
        return self._send(method, url, headers=headers, **more)

    def _send(self, method: str, url: str, **more: Any) -> httpx.Response:
        try:
            with self._client.stream(method, url, **more) as reply:
                parts, size = [], 0
                for part in reply.iter_bytes():
                    size += len(part)
                    if size > MAX_ANSWER:
                        raise InputError("The answer is larger than 50 MB. Ask for less.", "data")
                    parts.append(part)
        except httpx.InvalidURL as exc:
            raise InputError("The address is not valid.", "config") from exc
        except httpx.HTTPError as exc:
            raise InputError(f"No answer: {type(exc).__name__}", "network") from exc
        answer = httpx.Response(reply.status_code, headers=_plain_headers(reply.headers),
                                content=b"".join(parts), request=reply.request)  # fmt: skip
        code = answer.status_code
        if code in (401, 403):
            raise InputError(f"The server refused the login (HTTP {code}).", "auth")
        if code == 429:
            raise InputError("The server asks for fewer requests (HTTP 429).", "api",
                             _seconds(answer.headers.get("retry-after", "")))  # fmt: skip
        if code >= 300 and code != 304:
            raise InputError(f"The server answered with HTTP {code}.", "api")
        return answer

    def _json(self, method: str, url: str, **more: Any) -> Any:
        return self._decode(self._call(method, url, **more))

    @staticmethod
    def _decode(reply: httpx.Response) -> Any:
        try:
            return reply.json()
        except ValueError as exc:
            raise InputError("The answer is not JSON.", "data") from exc


def _plain_headers(headers: httpx.Headers) -> list[tuple[str, str]]:
    """The body is unpacked already, so these would be wrong."""
    return [(k, v) for k, v in headers.items() if k not in ("content-encoding", "content-length")]


def _seconds(value: str) -> float:
    return float(value) if value.strip().isdigit() else 30.0


def _identify(context: ssl.SSLContext, name: str, certificate: str, key: str) -> None:
    """The certificate that the server asks for. Its key never reaches an answer or a log."""
    try:
        found = x509.load_pem_x509_certificates(certificate.encode())[0]
    except (ValueError, IndexError) as exc:
        raise InputError(f"{name} holds no certificate in PEM format.", "config") from exc
    ends = found.not_valid_after_utc
    if ends < datetime.now(UTC):
        raise InputError(
            f"The client certificate {name} ended on {ends:%Y-%m-%d}. Store a new one.", "config"
        )
    if ends < datetime.now(UTC) + timedelta(days=30):
        logger.warning("client_certificate_ends", extra={"credential": name, "on": f"{ends:%F}"})
    # Python reads it only from a file. This one is private, and gone after the next lines.
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as file:
        file.write(f"{certificate.strip()}\n{key.strip()}\n")
        file.flush()
        try:
            context.load_cert_chain(file.name)
        except (ssl.SSLError, ValueError) as exc:
            raise InputError(
                f"The private key does not belong to the certificate {name}, or it has a password.",
                "config",
            ) from exc


class HttpSettings(Common):
    url: Url
    auth_header: str = Field(default="Authorization", pattern=r"^[A-Za-z0-9-]{1,60}$")
    auth_file: SecretName = ""  # the whole value, for example "Bearer abc"
    ca_file: SecretName = ""  # PEM, for a server with a certificate of your own authority
    client_cert_file: SecretName = ""  # PEM, when the server asks for a certificate
    client_key_file: SecretName = ""  # PEM, without a password

    @model_validator(mode="after")
    def _certificate_and_key(self) -> Self:
        if bool(self.client_cert_file) != bool(self.client_key_file):
            raise ValueError("A client certificate and its key belong together.")
        return self


@register
class ElasticInput(HttpBase):
    kind, title = "elasticsearch", "Elasticsearch and OpenSearch"

    class Settings(HttpSettings):
        index: str = Field(pattern=r"^[a-z0-9_.*,-]{1,250}$")
        time_field: str = Field(default="@timestamp", pattern=r"^[A-Za-z0-9_@.]{1,100}$")
        query: str = Field(default="*", max_length=2000)

    def fetch(self, position: dict[str, Any]) -> Fetched:
        s = self.s
        since = position.get("since") or (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        known = set(position.get("ids", []))
        body = {
            "size": s.batch, "sort": [{s.time_field: {"order": "asc", "format":
                                                      "strict_date_optional_time_nanos"}}],
            "query": {"bool": {"filter": [{"range": {s.time_field: {"gte": since}}},
                                          {"query_string": {"query": s.query}}]}},
        }  # fmt: skip
        answer = self._json("POST", f"{s.url.rstrip('/')}/{s.index}/_search", json=body)
        hits = answer.get("hits", {}).get("hits", [])
        records: Records = [h["_source"] for h in hits if h["_id"] not in known]
        if hits:
            since = str(hits[-1]["sort"][0])
            # Several documents can share the last moment, so their ids are remembered.
            same = [h["_id"] for h in hits if str(h["sort"][0]) == since]
            known = set(same) | (known if since == position.get("since") else set())
        return Fetched(
            records, {"since": since, "ids": sorted(known)}, more=len(records) == s.batch
        )


@register
class HttpInput(HttpBase):
    kind, title = "http", "Web API with JSON"
    version = 2  # logins, pages, time windows, field mapping

    class Settings(HttpSettings):
        # The request. {since}, {until}, {cursor}, {page} and {offset} are filled in.
        method: Literal["GET", "POST"] = "GET"
        params: dict[str, str] = Field(default_factory=dict, max_length=30)
        headers: dict[str, str] = Field(default_factory=dict, max_length=20)
        body: str = Field(default="", max_length=10_000)
        next_body: str = Field(default="", max_length=10_000)  # when there is a cursor already

        # Login. "header" sends auth_file as auth_header.
        auth: Literal["header", "basic", "query", "oauth2", "none"] = "header"
        username: str = Field(default="", max_length=200)  # basic: with auth_file as password
        auth_param: str = Field(default="", max_length=100, pattern=r"^[A-Za-z0-9_.-]*$")  # query
        token_url: Url | Literal[""] = ""  # oauth2: client credentials, with auth_file as secret
        client_id: str = Field(default="", max_length=300)
        scope: str = Field(default="", max_length=500)
        audience: str = Field(default="", max_length=500)
        token_params: dict[str, str] = Field(default_factory=dict, max_length=10)

        # The answer
        items: str = Field(default="", pattern=json_path.PATTERN)  # where the list is
        id_field: str = Field(default="", pattern=json_path.PATTERN)  # empty: the whole record

        # Pages
        pagination: Literal["none", "next_url", "link_header", "cursor", "page", "offset"] = "none"
        next_path: str = Field(default="", pattern=json_path.PATTERN)  # next address or cursor
        page_param: str = Field(default="", max_length=100, pattern=r"^[\w.$\[\]-]*$")
        first_page: int = Field(default=1, ge=0, le=1)
        max_pages: int = Field(default=20, ge=1, le=1000)
        keep_cursor: bool = False  # go on from the last cursor in the next round

        # Only what is new
        time_field: str = Field(default="", pattern=json_path.PATTERN)
        time_format: Literal["iso", "iso_ms", "epoch", "epoch_ms"] = "iso"
        start_minutes: int = Field(default=60, ge=1, le=525_600)
        overlap_seconds: int = Field(default=60, ge=0, le=86_400)

        # Care for the other side
        requests_per_minute: int = Field(default=60, ge=1, le=6000)
        retries: int = Field(default=3, ge=0, le=10)

        # What the fields mean. Empty: the parser above decides.
        source_type: str = Field(default="web_api", pattern=NAME)
        fields: dict[str, str] = Field(default_factory=dict, max_length=60)
        constants: dict[str, str] = Field(default_factory=dict, max_length=30)
        value_map: dict[str, dict[str, str]] = Field(default_factory=dict, max_length=20)
        when: list[Condition] = Field(default_factory=list, max_length=40)
        required: list[str] = Field(default_factory=list, max_length=20)

        @field_validator("items", "id_field", "next_path", "time_field")
        @classmethod
        def _path(cls, value: str) -> str:
            json_path.parse(value)
            return value

        @field_validator("required")
        @classmethod
        def _paths(cls, values: list[str]) -> list[str]:
            for value in values:
                json_path.parse(value)
            return values

        @field_validator("headers")
        @classmethod
        def _no_secrets(cls, value: dict[str, str]) -> dict[str, str]:
            if any(k.lower() in ("authorization", "cookie", "x-api-key") for k in value):
                raise ValueError("put the login into a credential, not into a header")
            return value

        @model_validator(mode="after")
        def _complete(self) -> Self:
            needs = {
                "basic": ("username", "auth_file"), "query": ("auth_param", "auth_file"),
                "oauth2": ("token_url", "client_id", "auth_file"),
            }.get(self.auth, ())  # fmt: skip
            if missing := [n for n in needs if not getattr(self, n)]:
                raise ValueError(f"auth {self.auth} also needs {', '.join(missing)}")
            needs = {
                "next_url": ("next_path",), "cursor": ("next_path", "page_param"),
                "page": ("page_param",), "offset": ("page_param",),
            }.get(self.pagination, ())  # fmt: skip
            if missing := [n for n in needs if not getattr(self, n)]:
                raise ValueError(f"pagination {self.pagination} also needs {', '.join(missing)}")
            if self.method == "GET" and (self.body or self.next_body):
                raise ValueError("a body needs the method POST")
            for text in filter(None, (self.body, self.next_body)):
                filled = text
                for mark in _PLACEHOLDERS:
                    filled = filled.replace(mark, "0")
                try:
                    json.loads(filled)
                except ValueError as exc:
                    raise ValueError("the body is not valid JSON") from exc
            self.mapping()
            return self

        def mapping(self) -> CustomParserDefinition | None:
            if not (self.fields or self.constants):
                return None
            return CustomParserDefinition(
                format="json", fields=self.fields, constants=self.constants,
                value_map=self.value_map, timestamp_field=self.time_field, when=self.when,
            )  # fmt: skip

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._token = ""
        self._token_until = 0.0
        self._not_before = 0.0

    # --- one request ---

    def _access_token(self) -> str:
        if not self._token or time.monotonic() > self._token_until:
            s = self.s
            form = {"grant_type": "client_credentials", "client_id": s.client_id,
                    "client_secret": self.setup.secret(s.auth_file)}  # fmt: skip
            form |= {"scope": s.scope} if s.scope else {}
            form |= {"audience": s.audience} if s.audience else {}
            form |= {k: v for k, v in s.token_params.items() if k not in form}
            answer = self._decode(self._send("POST", s.token_url, data=form))
            token = answer.get("access_token") if isinstance(answer, dict) else None
            if not isinstance(token, str) or not token:
                raise InputError("The token address answered without an access_token.", "auth")
            self._token = token
            try:
                lifetime = float(answer.get("expires_in") or 300)
            except (TypeError, ValueError):
                lifetime = 300
            self._token_until = time.monotonic() + max(30, lifetime - 60)
        return self._token

    def _headers(self) -> dict[str, str]:
        s = self.s
        headers = {"Accept": "application/json", **s.headers}
        if s.auth == "header":
            headers |= super()._headers()
        elif s.auth == "basic":
            pair = f"{s.username}:{self.setup.secret(s.auth_file)}".encode()
            headers["Authorization"] = f"Basic {base64.b64encode(pair).decode()}"
        elif s.auth == "oauth2":
            headers["Authorization"] = f"Bearer {self._access_token()}"
        return headers

    def _ask(self, url: str, params: dict[str, str], body: str) -> httpx.Response:
        """One page, with pauses and repeats."""
        s = self.s
        if s.auth == "query":
            params = {**params, s.auth_param: self.setup.secret(s.auth_file)}
        more: dict[str, Any] = {"params": params} if params else {}
        if body:
            more |= {"content": body.encode(), "headers": {"Content-Type": "application/json"}}
        for attempt in range(s.retries + 1):
            time.sleep(max(0.0, self._not_before - time.monotonic()))
            self._not_before = time.monotonic() + 60 / s.requests_per_minute
            try:
                return self._call(s.method, url, **more)
            except InputError as exc:
                if exc.kind == "auth" and s.auth == "oauth2" and self._token and attempt == 0:
                    self._token = ""  # it may have been withdrawn
                    continue
                server = exc.kind == "network" or "HTTP 5" in str(exc) or exc.retry_after
                if attempt == s.retries or not server or exc.retry_after > MAX_WAIT:
                    raise
                time.sleep(exc.retry_after or min(MAX_WAIT, 2.0**attempt))
        raise InputError("No answer.", "network")  # never reached

    # --- a round ---

    def _time(self, moment: datetime) -> str:
        style = self.s.time_format
        if style == "epoch":
            return str(int(moment.timestamp()))
        if style == "epoch_ms":
            return str(int(moment.timestamp() * 1000))
        text = moment.astimezone(UTC).isoformat(
            timespec="milliseconds" if style == "iso_ms" else "seconds"
        )
        return text.replace("+00:00", "Z")

    def fetch(self, position: dict[str, Any]) -> Fetched:
        s = self.s
        now = datetime.now(UTC)
        newest = parse_time(position.get("newest"))
        since = (newest - timedelta(seconds=s.overlap_seconds) if newest
                 else now - timedelta(minutes=s.start_minutes))  # fmt: skip
        cursor = str(position.get("cursor") or "") if s.keep_cursor else ""
        known: list[str] = list(position.get("ids", []))
        seen, records, refused = set(known), list[str | dict[str, Any]](), 0
        page, offset, following, more = s.first_page, 0, "", False

        for turn in range(s.max_pages):
            marks = {"{since}": self._time(since), "{until}": self._time(now), "{cursor}": cursor,
                     "{page}": str(page), "{offset}": str(offset)}  # fmt: skip
            if following:
                url, params = following, {}
            else:
                url = _fill(s.url, marks)
                params = {k: v for k, v in ((k, _fill(v, marks)) for k, v in s.params.items()) if v}
                in_body = "{cursor}" in s.body + s.next_body
                if s.pagination == "cursor" and cursor and not in_body:
                    params[s.page_param] = cursor
                elif s.pagination in ("page", "offset") and "{" + s.pagination + "}" not in s.body:
                    params[s.page_param] = str(page if s.pagination == "page" else offset)
            body = s.next_body if cursor and s.next_body else s.body
            reply = self._ask(url, params, _fill(body, marks))
            data = self._decode(reply)
            found = self._items(data)
            for item in found:
                if any(json_path.first(item, path) in (None, "") for path in s.required):
                    refused += 1
                    continue
                key = self._key(item)
                if key in seen:
                    continue
                seen.add(key)
                known.append(key)
                records.append(item)
                if s.time_field:
                    moment = parse_time(json_path.first(item, s.time_field))
                    if moment and moment <= now + timedelta(minutes=5):
                        newest = max(newest, moment) if newest else moment

            following, cursor, go_on = self._next(data, reply, url, cursor, bool(found))
            page, offset = page + 1, offset + len(found)
            if not go_on:
                break
            more = turn == s.max_pages - 1
        after = {"ids": known[-5000:]}
        if newest:
            after["newest"] = newest.isoformat()  # type: ignore[assignment]
        if s.keep_cursor and cursor:
            after["cursor"] = cursor  # type: ignore[assignment]
        return Fetched(records, after, more=more and bool(records), refused=refused)

    def _items(self, data: Any) -> list[dict[str, Any]]:
        found = json_path.find(data, self.s.items) if self.s.items else [data]
        if len(found) == 1 and isinstance(found[0], list):
            found = found[0]
        elif len(found) == 1 and found[0] is None:
            found = []
        elif not found or not all(isinstance(i, dict) for i in found):
            raise InputError("The answer holds no list at this place.", "data")
        elif not self.s.items:
            raise InputError("The answer is not a list. Say where the list is.", "data")
        return [i for i in found if isinstance(i, dict)]

    def _key(self, item: dict[str, Any]) -> str:
        if not self.s.id_field:
            text = json.dumps(item, sort_keys=True, default=str)
            return hashlib.sha256(text.encode()).hexdigest()[:24]
        value = json_path.first(item, self.s.id_field)
        if value is None:
            raise InputError(f"A record has no field {self.s.id_field}.", "data")
        return str(value)

    def _next(
        self, data: Any, reply: httpx.Response, url: str, cursor: str, found: bool
    ) -> tuple[str, str, bool]:
        """The next address, the next cursor, and whether there is another page."""
        style = self.s.pagination
        if style == "next_url":
            return (
                self._same_server(url, json_path.first(data, self.s.next_path)),
                cursor,
                bool(json_path.first(data, self.s.next_path)),
            )
        if style == "link_header":
            target = reply.links.get("next", {}).get("url")
            return self._same_server(url, target), cursor, bool(target)
        if style == "cursor":
            value = json_path.first(data, self.s.next_path)
            if value in (None, "", False) or str(value) == cursor:
                return "", cursor, False
            return "", str(value), found
        return "", cursor, found and style in ("page", "offset")

    def _same_server(self, url: str, target: Any) -> str:
        """The login is only ever sent to the server that the administrator named."""
        if not target:
            return ""
        full = urljoin(url, str(target))
        ours, theirs = urlsplit(self.s.url), urlsplit(full)
        if (ours.scheme, ours.hostname, ours.port) != (theirs.scheme, theirs.hostname, theirs.port):
            raise InputError("The next page is on another server, so it was not opened.", "data")
        return full


def _fill(text: str, marks: dict[str, str]) -> str:
    for mark, value in marks.items():
        text = text.replace(mark, value)
    return text
