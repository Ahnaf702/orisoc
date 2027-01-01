"""Single sign-on with SAML 2.0: the browser carries a request to the identity provider and brings
back an assertion that the provider signed.

What counts is only what the signature covers, and the signature is checked with the certificate in
the settings, never with one from the message. The answer has to belong to a request of this
browser, to be meant for OriSOC, and to be fresh. It works once.
"""

import base64
import secrets
import zlib
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode
from xml.sax.saxutils import escape, quoteattr

from lxml import etree
from signxml import DigestAlgorithm, SignatureConfiguration, SignatureMethod, XMLVerifier
from signxml.exceptions import InvalidInput, InvalidSignature

from app.core.errors import AuthenticationError, BadRequestError
from app.core.postgres import Pool, Postgres
from app.services.sign_in import SamlSettings, SignInService, SsoSettings
from app.services.sso import STATE_MINUTES, SsoResult, SsoService, hash_state

P, A = "urn:oasis:names:tc:SAML:2.0:protocol", "urn:oasis:names:tc:SAML:2.0:assertion"
NS = {"p": P, "a": A}
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
LEEWAY = timedelta(seconds=90)
MAX_MESSAGE = 1_000_000
BAD = "The answer of the identity provider is not valid."
_TRUSTED = SignatureConfiguration(
    signature_methods=frozenset({
        SignatureMethod.RSA_SHA256, SignatureMethod.RSA_SHA384, SignatureMethod.RSA_SHA512,
        SignatureMethod.ECDSA_SHA256, SignatureMethod.ECDSA_SHA384, SignatureMethod.ECDSA_SHA512}),
    digest_algorithms=frozenset({DigestAlgorithm.SHA256, DigestAlgorithm.SHA384, DigestAlgorithm.SHA512}),
    require_x509=True,
)  # fmt: skip


class SamlService:
    def __init__(
        self, pool: Pool, sign_in: SignInService, sso: SsoService, public_url: str
    ) -> None:
        self.pool, self.sign_in, self.sso = pool, sign_in, sso
        base = public_url.rstrip("/")
        self.entity_id = f"{base}/api/v1/auth/saml/metadata"
        self.acs = f"{base}/api/v1/auth/saml/acs"

    def metadata(self) -> str:
        """What the identity provider needs to know about OriSOC."""
        return (
            f'<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
            f'entityID={quoteattr(self.entity_id)}><md:SPSSODescriptor AuthnRequestsSigned="false" '
            f'WantAssertionsSigned="true" protocolSupportEnumeration="{P}"><md:AssertionConsumerService '
            f'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location={quoteattr(self.acs)} '
            'index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>'
        )

    def _settings(self, tenant: str) -> SamlSettings:
        found = self.sign_in.policy(tenant).saml
        if not found.is_enabled:
            raise BadRequestError("The sign-in with SAML is not turned on.")
        return found

    def start(self, tenant: str) -> tuple[str, str]:
        settings = self._settings(tenant)
        state, request_id = f"{tenant}.{secrets.token_urlsafe(32)}", f"_{secrets.token_hex(20)}"
        Postgres(self.pool, tenant).run(
            "INSERT INTO login_states (state, nonce, verifier) VALUES (%s, %s, 'saml')",
            [hash_state(state), request_id])  # fmt: skip
        request = (
            f'<p:AuthnRequest xmlns:p="{P}" xmlns:a="{A}" ID="{request_id}" Version="2.0" '
            f'IssueInstant="{datetime.now(UTC):%Y-%m-%dT%H:%M:%SZ}" Destination={quoteattr(settings.sign_in_url)} '
            f'AssertionConsumerServiceURL={quoteattr(self.acs)} '
            'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
            f"<a:Issuer>{escape(self.entity_id)}</a:Issuer></p:AuthnRequest>"
        )  # fmt: skip
        packed = zlib.compress(request.encode(), 9)[2:-4]  # raw DEFLATE, as the binding wants it
        query = urlencode({"SAMLRequest": base64.b64encode(packed).decode(), "RelayState": state})
        return f"{settings.sign_in_url}{'&' if '?' in settings.sign_in_url else '?'}{query}", state

    def finish(self, state: str, message: str) -> SsoResult:
        tenant = state.partition(".")[0]
        row = Postgres(self.pool, tenant).one(
            "DELETE FROM login_states WHERE state = %s AND verifier = 'saml' "
            f"AND created_at > now() - interval '{STATE_MINUTES} minutes' RETURNING nonce",
            [hash_state(state)])  # fmt: skip
        if row is None:
            raise AuthenticationError("This sign-in took too long. Start again.")
        settings = self._settings(tenant)
        claims = self.read(settings, message, row["nonce"])
        factors = [
            "provider",
            *(["second"] if claims["context"] in settings.second_factor_contexts else []),
        ]
        accepted = SsoSettings.model_construct(
            is_enabled=True, issuer=settings.entity_id, groups_claim="groups", roles=settings.roles,
            create_users=settings.create_users)  # fmt: skip
        return self.sso.accept(tenant, accepted, claims, factors)

    def read(
        self, s: SamlSettings, message: str, request_id: str, now: datetime | None = None
    ) -> dict[str, Any]:
        """The facts of a valid assertion. Everything is read from the part that was signed."""
        if len(message) > MAX_MESSAGE:
            raise AuthenticationError(BAD)
        try:
            content = base64.b64decode(message, validate=False)
            if b"<!DOCTYPE" in content or b"<!ENTITY" in content:
                raise AuthenticationError(BAD)
            root = etree.fromstring(content, etree.XMLParser(
                resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False,
                remove_comments=True))  # fmt: skip
        except (ValueError, etree.XMLSyntaxError) as exc:
            raise AuthenticationError(BAD) from exc
        if root.tag != f"{{{P}}}Response":
            raise AuthenticationError(BAD)
        if root.find("a:EncryptedAssertion", NS) is not None:
            raise AuthenticationError("The identity provider encrypts assertions. Turn that off, as HTTPS "
                                      "protects them.")  # fmt: skip
        status = root.find("p:Status/p:StatusCode", NS)
        if status is None or status.get("Value") != SUCCESS:
            raise AuthenticationError("The identity provider refused this sign-in.")
        found = self._signed(s, root)
        self._check(s, found, request_id, now or datetime.now(UTC))
        values: dict[str, list[str]] = {}
        for item in found.findall("a:AttributeStatement/a:Attribute", NS):
            values.setdefault(str(item.get("Name")), []).extend(
                (v.text or "").strip() for v in item.findall("a:AttributeValue", NS))  # fmt: skip
        name = (found.findtext("a:Subject/a:NameID", "", NS) or "").strip()
        email = (values.get(s.email_attribute) or [""])[0] or (name if "@" in name else "")
        context = (
            found.findtext("a:AuthnStatement/a:AuthnContext/a:AuthnContextClassRef", "", NS) or ""
        )
        return {"sub": name, "email": email.lower(), "name": (values.get(s.name_attribute) or [""])[0],
                "groups": values.get(s.groups_attribute, []), "context": context.strip()}  # fmt: skip

    @staticmethod
    def _signed(s: SamlSettings, root: Any) -> Any:
        """The assertion, as the verifier returns it. An element beside it does not count."""
        try:
            results = XMLVerifier().verify(root, x509_cert=s.certificate.strip(), expect_config=_TRUSTED,
                                           id_attribute="ID")  # fmt: skip
        except (InvalidSignature, InvalidInput, ValueError, etree.LxmlError) as exc:
            raise AuthenticationError(BAD) from exc
        for result in results if isinstance(results, list) else [results]:
            signed = result.signed_xml
            if signed is None:
                continue
            if signed.tag == f"{{{A}}}Assertion":
                return signed
            inside = signed.findall("a:Assertion", NS) if signed.tag == f"{{{P}}}Response" else []
            if len(inside) == 1:
                return inside[0]
        raise AuthenticationError(BAD)

    def _check(self, s: SamlSettings, assertion: Any, request_id: str, now: datetime) -> None:
        if (assertion.findtext("a:Issuer", "", NS) or "").strip() != s.entity_id:
            raise AuthenticationError("Another identity provider signed this.")
        conditions = assertion.find("a:Conditions", NS)
        if conditions is None or not _fresh(conditions, now, needs_end=True):
            raise AuthenticationError(
                "The answer of the identity provider is too old. Check both clocks."
            )
        audiences = [
            (a.text or "").strip()
            for a in conditions.findall("a:AudienceRestriction/a:Audience", NS)
        ]
        if self.entity_id not in audiences:
            raise AuthenticationError("This sign-in was meant for another application.")
        for item in assertion.findall("a:Subject/a:SubjectConfirmation", NS):
            data = item.find("a:SubjectConfirmationData", NS)
            if (item.get("Method") == BEARER and data is not None and data.get("Recipient") == self.acs
                    and data.get("InResponseTo") == request_id and _fresh(data, now, needs_end=True)):  # fmt: skip
                break
        else:
            raise AuthenticationError("This answer belongs to another sign-in.")
        if not (assertion.findtext("a:Subject/a:NameID", "", NS) or "").strip():
            raise AuthenticationError("The identity provider did not say who this is.")


def _fresh(element: Any, now: datetime, *, needs_end: bool) -> bool:
    try:
        begin, end = (datetime.fromisoformat(v.replace("Z", "+00:00")) if (v := element.get(n)) else None
                      for n in ("NotBefore", "NotOnOrAfter"))  # fmt: skip
        if end is None and needs_end:
            return False
        return (begin is None or begin - LEEWAY <= now) and (end is None or now < end + LEEWAY)
    except (ValueError, TypeError):
        return False
