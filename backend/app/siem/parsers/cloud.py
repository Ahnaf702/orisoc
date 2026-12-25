"""Cloud and identity platforms: AWS, Microsoft Entra ID, Azure, Microsoft 365, Defender XDR,
Google Cloud and Okta. All of them deliver JSON."""

from typing import Any

from app.siem.parsers.base import (
    Envelope,
    Parsed,
    Parser,
    Record,
    base,
    parse_time,
    pick,
    register,
)  # fmt: skip


@register
class CloudTrailParser(Parser):
    name, title = "aws_cloudtrail", "AWS CloudTrail"
    vendor, product = "AWS", "CloudTrail"
    sample = (
        '{"eventVersion": "1.09", "eventTime": "2026-12-25T10:15:00Z", '
        '"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", '
        '"awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.45", "userAgent": "Mozilla/5.0", '
        '"userIdentity": {"type": "Root", "accountId": "111122223333", '
        '"arn": "arn:aws:iam::111122223333:root"}, "responseElements": {"ConsoleLogin": "Success"}, '
        '"additionalEventData": {"MFAUsed": "No"}, "recipientAccountId": "111122223333"}'
    )
    _LOGGING = frozenset({"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
                          "DeleteFlowLogs", "DeleteDetector", "StopConfigurationRecorder"})  # fmt: skip
    _IDENTITY = {
        "CreateUser": "account_created", "DeleteUser": "account_deleted",
        "AddUserToGroup": "group_member_added", "RemoveUserFromGroup": "group_member_removed",
        "CreateAccessKey": "account_changed", "AttachUserPolicy": "account_changed",
        "PutUserPolicy": "account_changed", "AttachRolePolicy": "account_changed",
        "CreateLoginProfile": "account_changed", "UpdateLoginProfile": "password_changed",
        "ChangePassword": "password_changed", "DeactivateMFADevice": "account_changed",
    }  # fmt: skip

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and "eventSource" in record and "eventName" in record

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        name = str(record.get("eventName"))
        kind = str(pick(record, "userIdentity.type") or "")
        user = pick(record, "userIdentity.userName", "userIdentity.sessionContext.sessionIssuer.userName",
                    "userIdentity.invokedBy") or ("root" if kind == "Root" else "")  # fmt: skip
        failed = bool(record.get("errorCode"))
        event = base(env, self, f"{name} by {user or kind or 'unknown'}")
        event.update(
            timestamp=parse_time(record.get("eventTime")), host=pick(record, "recipientAccountId"),
            process="", category="cloud", action="api_call", event_code=name, user=user,
            outcome="failure" if failed else "success", src_ip=record.get("sourceIPAddress"),
            user_agent=record.get("userAgent"), severity="low" if failed else "informational",
            target_user=pick(record, "requestParameters.userName"),
            fields={
                "service": record.get("eventSource"), "region": record.get("awsRegion"),
                "identity_type": kind, "arn": pick(record, "userIdentity.arn"),
                "error": record.get("errorCode"), "read_only": record.get("readOnly"),
                "mfa_used": pick(record, "additionalEventData.MFAUsed"),
                "trail": pick(record, "requestParameters.name"),
            },
        )  # fmt: skip
        if name == "ConsoleLogin":
            ok = pick(record, "responseElements.ConsoleLogin") == "Success"
            event.update(category="authentication", action="logon",
                         outcome="success" if ok else "failure",
                         severity="medium" if kind == "Root" else "informational" if ok else "low")  # fmt: skip
        elif name in self._LOGGING:
            event.update(category="configuration", severity="high", action="logging_disabled"
                         if name.startswith(("Stop", "Delete")) else "config_changed")  # fmt: skip
        elif name in self._IDENTITY:
            event.update(category="identity", action=self._IDENTITY[name], severity="low")
        return event


@register
class MicrosoftParser(Parser):
    name, title = "microsoft_cloud", "Microsoft Entra ID, Azure, Microsoft 365 and Defender XDR"
    vendor, product = "Microsoft", "Azure"
    sample = (
        '{"time": "2026-12-25T10:15:00Z", "category": "SignInLogs", "properties": {'
        '"createdDateTime": "2026-12-25T10:15:00Z", "userPrincipalName": "alice@corp.example", '
        '"ipAddress": "203.0.113.45", "appDisplayName": "Office 365", '
        '"status": {"errorCode": 50126, "failureReason": "Invalid username or password"}, '
        '"location": {"countryOrRegion": "NL"}, "riskLevelDuringSignIn": "medium"}}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and any((
            "userPrincipalName" in record and "status" in record and "appDisplayName" in record,
            "category" in record and "properties" in record and "time" in record,
            "activityDisplayName" in record and "initiatedBy" in record,
            "Workload" in record and "Operation" in record,
            "time" in record and "operationName" in record and "resourceId" in record,
            "serviceSource" in record and "title" in record,
        ))  # fmt: skip

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        event = base(env, self, "")
        event.update(process="", host="", severity="informational",
                     timestamp=parse_time(record.get("time")) or env.timestamp)  # fmt: skip
        if "serviceSource" in record:
            return self._defender(record, event)
        if "Workload" in record:
            return self._m365(record, event)
        body = record.get("properties")
        body = body if isinstance(body, dict) else record
        if "userPrincipalName" in body and "status" in body:
            return self._sign_in(body, event)
        if "activityDisplayName" in body:
            return self._directory(body, event)
        return self._activity(record, event)

    @staticmethod
    def _sign_in(body: Record, event: Parsed) -> Parsed:
        code = str(pick(body, "status.errorCode") or "0")
        ok = code == "0"
        risk = str(pick(body, "riskLevelDuringSignIn", "riskLevelAggregated") or "none").lower()
        event.update(
            product="Entra ID", category="authentication", action="logon",
            outcome="success" if ok else "failure", event_code=code,
            timestamp=parse_time(body.get("createdDateTime")) or event["timestamp"],
            user=body.get("userPrincipalName"),
            src_ip=body.get("ipAddress"), src_country=pick(body, "location.countryOrRegion"),
            host=pick(body, "deviceDetail.displayName"), user_agent=body.get("userAgent"),
            severity=risk if risk in ("medium", "high") else "informational" if ok else "low",
            message=f"Sign-in to {body.get('appDisplayName')} by {body.get('userPrincipalName')}"
            + ("" if ok else f" failed: {pick(body, 'status.failureReason') or code}"),
            fields={"application": body.get("appDisplayName"), "risk": risk,
                    "conditional_access": body.get("conditionalAccessStatus"),
                    "client": body.get("clientAppUsed")},
        )  # fmt: skip
        return event

    @staticmethod
    def _directory(body: Record, event: Parsed) -> Parsed:
        name = str(body.get("activityDisplayName"))
        lower = name.lower()
        action = next((a for words, a in (
            ("add user", "account_created"), ("delete user", "account_deleted"),
            ("add member to", "group_member_added"), ("remove member from", "group_member_removed"),
            ("password", "password_changed"), ("update user", "account_changed"),
        ) if words in lower), "config_changed")  # fmt: skip
        event.update(
            product="Entra ID", category="identity", action=action, event_code=name, message=name,
            timestamp=parse_time(pick(body, "activityDateTime")) or event["timestamp"],
            user=pick(body, "initiatedBy.user.userPrincipalName", "initiatedBy.app.displayName"),
            src_ip=pick(body, "initiatedBy.user.ipAddress"),
            target_user=pick(body, "targetResources.0.userPrincipalName",
                             "targetResources.0.displayName"),
            outcome="success" if str(body.get("result")).lower() == "success" else "failure",
            severity="medium" if "role" in lower and "add" in lower else "low",
        )  # fmt: skip
        return event

    @staticmethod
    def _activity(record: Record, event: Parsed) -> Parsed:
        operation = str(pick(record, "operationName.value", "operationName") or "")
        ok = str(pick(record, "resultType", "resultSignature") or "").lower() in (
            "success", "succeeded", "start", "accept", "accepted", "0",
        )  # fmt: skip
        event.update(
            category="cloud", action="api_call", event_code=operation, message=operation,
            src_ip=record.get("callerIpAddress"),
            user=pick(record, "identity.claims.upn", "caller", "properties.caller"),
            outcome="success" if ok else "failure",
            fields={"category": record.get("category"), "resource": record.get("resourceId")},
        )  # fmt: skip
        if "/diagnosticsettings/delete" in operation.lower():
            event.update(category="configuration", action="logging_disabled", severity="high")
        return event

    @staticmethod
    def _m365(record: Record, event: Parsed) -> Parsed:
        operation = str(record.get("Operation"))
        ok = str(record.get("ResultStatus") or "Succeeded").lower() in (
            "succeeded", "success", "true", "partiallysucceeded",
        )  # fmt: skip
        is_login = operation in ("UserLoggedIn", "UserLoginFailed", "MailboxLogin")
        event.update(
            product="Microsoft 365", category="authentication" if is_login else "cloud",
            action="logon" if is_login else "api_call", event_code=operation, message=operation,
            timestamp=parse_time(record.get("CreationTime")), user=record.get("UserId"),
            src_ip=record.get("ClientIP") or record.get("ActorIpAddress"),
            outcome="failure" if operation == "UserLoginFailed" or not ok else "success",
            file_path=record.get("SourceFileName") or record.get("ObjectId"),
            fields={"workload": record.get("Workload")},
        )  # fmt: skip
        if operation in ("New-InboxRule", "Set-InboxRule"):
            event.update(category="configuration", action="config_changed", severity="medium")
        return event

    @staticmethod
    def _defender(record: Record, event: Parsed) -> Parsed:
        evidence = record.get("evidence")
        items = [e for e in evidence if isinstance(e, dict)] if isinstance(evidence, list) else []

        def first(*paths: str) -> Any:
            return next((v for e in items if (v := pick(e, *paths))), None)

        event.update(
            product="Defender XDR", category="threat", action="threat_detected",
            outcome="unknown", timestamp=parse_time(pick(record, "createdDateTime")),
            severity=record.get("severity"), rule_name=record.get("title"),
            message=record.get("title"), event_code=record.get("category"),
            host=first("deviceDnsName"), user=first("userAccount.accountName"),
            file_hash=first("fileDetails.sha256", "imageFile.sha256"),
            file_path=first("fileDetails.fileName"),
            fields={"service": record.get("serviceSource"), "status": record.get("status"),
                    "techniques": ", ".join(record.get("mitreTechniques") or []),
                    "link": record.get("alertWebUrl")},
        )  # fmt: skip
        return event


@register
class GoogleCloudParser(Parser):
    name, title = "gcp_audit", "Google Cloud audit logs"
    vendor, product = "Google", "Google Cloud"
    sample = (
        '{"timestamp": "2026-12-25T10:15:00Z", "severity": "NOTICE", '
        '"logName": "projects/demo/logs/cloudaudit.googleapis.com%2Factivity", "protoPayload": {'
        '"methodName": "google.iam.admin.v1.CreateServiceAccountKey", '
        '"serviceName": "iam.googleapis.com", "authenticationInfo": {'
        '"principalEmail": "alice@corp.example"}, "requestMetadata": {"callerIp": "203.0.113.45"}}}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and isinstance(record.get("protoPayload"), dict)

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        method = str(pick(record, "protoPayload.methodName") or "")
        failed = bool(pick(record, "protoPayload.status.code"))
        event = base(env, self, method)
        event.update(
            timestamp=parse_time(record.get("timestamp")), host="", process="", category="cloud",
            action="api_call", event_code=method, severity=record.get("severity"),
            user=pick(record, "protoPayload.authenticationInfo.principalEmail"),
            src_ip=pick(record, "protoPayload.requestMetadata.callerIp"),
            user_agent=pick(record, "protoPayload.requestMetadata.callerSuppliedUserAgent"),
            outcome="failure" if failed else "success",
            fields={"service": pick(record, "protoPayload.serviceName"),
                    "resource": pick(record, "protoPayload.resourceName")},
        )  # fmt: skip
        if "DeleteSink" in method:
            event.update(category="configuration", action="logging_disabled", severity="high")
        return event


@register
class OktaParser(Parser):
    name, title = "okta", "Okta System Log"
    vendor, product = "Okta", "Okta"
    sample = (
        '{"eventType": "user.session.start", "published": "2026-12-25T10:15:00.000Z", '
        '"severity": "WARN", "displayMessage": "User login to Okta", '
        '"actor": {"alternateId": "alice@corp.example"}, "client": {"ipAddress": "203.0.113.45", '
        '"geographicalContext": {"country": "Netherlands"}, "userAgent": {"rawUserAgent": "curl"}}, '
        '"outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"}}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and "eventType" in record and "actor" in record

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        kind = str(record.get("eventType"))
        action, category = next((pair for prefix, pair in {
            "user.session.start": ("logon", "authentication"),
            "user.authentication": ("other", "authentication"),
            "user.session.end": ("logoff", "authentication"),
            "user.lifecycle.create": ("account_created", "identity"),
            "user.lifecycle.delete": ("account_deleted", "identity"),
            "user.account.lock": ("account_locked", "identity"),
            "user.account.update_password": ("password_changed", "identity"),
            "user.account.reset_password": ("password_changed", "identity"),
            "group.user_membership.add": ("group_member_added", "identity"),
            "group.user_membership.remove": ("group_member_removed", "identity"),
            "user.account.privilege.grant": ("account_changed", "identity"),
            "policy.": ("config_changed", "configuration"),
        }.items() if kind.startswith(prefix)), ("other", "identity"))  # fmt: skip
        result = str(pick(record, "outcome.result") or "").upper()
        event = base(env, self, str(record.get("displayMessage") or kind))
        event.update(
            timestamp=parse_time(record.get("published")), host="", process="", category=category,
            action=action, event_code=kind, user=pick(record, "actor.alternateId"),
            target_user=pick(record, "target.0.alternateId"),
            src_ip=pick(record, "client.ipAddress"),
            src_country=pick(record, "client.geographicalContext.country"),
            user_agent=pick(record, "client.userAgent.rawUserAgent"),
            severity={"WARN": "low", "ERROR": "medium"}.get(str(record.get("severity")), "informational"),
            outcome={"SUCCESS": "success", "ALLOW": "success", "FAILURE": "failure",
                     "DENY": "failure"}.get(result, "unknown"),
            fields={"reason": pick(record, "outcome.reason")},
        )  # fmt: skip
        return event
