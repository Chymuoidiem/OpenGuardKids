from datetime import datetime, timezone
import idna
import re
from typing import Annotated, Literal
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints, field_validator, model_validator


ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
LoginName = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-zA-Z0-9_.@+-]{3,120}$")]
NewPassword = Annotated[str, StringConstraints(min_length=10, max_length=128)]
Password = Annotated[str, StringConstraints(min_length=1, max_length=128)]
Otp = Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$")]
HexDigest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
SecretToken = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
Seconds = Annotated[int, Field(strict=True, ge=0, le=86400)]
Version = Annotated[int, Field(strict=True, ge=1, le=2**53 - 1)]
AgeBand = Literal["6-11"]
ProfilePreset = Literal["strict", "balanced", "relaxed"]
KnownCategory = Literal["education", "entertainment", "social", "games", "age_inappropriate",
                        "adult", "gambling", "violence"]
Category = KnownCategory | Literal["uncategorized"]


def utc_text(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Closed(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Register(Closed):
    login: LoginName
    password: NewPassword
    display_name: ShortText | None = None


class Login(Closed):
    login: LoginName
    password: Password
    otp: Otp | None = None
    recovery_code: SecretToken | None = None


class UninstallLogin(Login):
    installation_proof: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class Reauthenticate(Closed):
    password: Password
    otp: Otp | None = None
    purpose: Literal["totp-setup", "totp-disable", "device-revoke", "data-delete", "uninstall"]


class Capability(Closed):
    reauth_token: SecretToken


class VerifyTotp(Closed):
    otp: Otp


def valid_timezone(value):
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError("Invalid IANA timezone") from None
    return value


class ChildDraft(Closed):
    nickname: ShortText
    age_band: AgeBand = "6-11"
    timezone: Annotated[str, StringConstraints(min_length=1, max_length=80)] = "Asia/Ho_Chi_Minh"
    preset: ProfilePreset | None = None

    @field_validator("timezone")
    @classmethod
    def timezone_exists(cls, value):
        return valid_timezone(value)


class ChildPatch(Closed):
    nickname: ShortText | None = None
    age_band: AgeBand | None = None

    @model_validator(mode="after")
    def reject_explicit_nulls(self):
        if any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("Omit unchanged fields instead of sending null")
        return self


class EnrollCreate(Closed):
    child_id: UUID
    consent_version: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,32}$")]


class EnrollComplete(Closed):
    code: Annotated[str, StringConstraints(pattern=r"^[23456789A-HJ-NP-Z]{8}$")]
    installation_id_hash: HexDigest
    device_proof: HexDigest


class Refresh(Closed):
    refresh_token: SecretToken


class ChildView(Closed):
    child_id: UUID


class SlotMatrix(Closed):
    encoding: Literal["weekly_boolean_matrix"] = "weekly_boolean_matrix"
    days: Annotated[list[Annotated[list[StrictBool], Field(min_length=48, max_length=48)]],
                    Field(min_length=7, max_length=7)]


class Quota(Closed):
    weekday_sec: Seconds | None = 5400
    weekend_sec: Seconds | None = 5400


class AppRule(Closed):
    id: UUID
    name: ShortText
    sha256: HexDigest | None = None
    group_id: ShortText | None = None
    action: Literal["allow", "block"]
    reason: Reason | None = None

    @field_validator("name")
    @classmethod
    def executable_basename(cls, value):
        if not re.fullmatch(r"[^\\/:*?\"<>|\x00-\x1f]+\.exe", value, re.IGNORECASE):
            raise ValueError("Expected executable basename")
        normalized = value.casefold()
        if len(normalized) > 64:
            raise ValueError("Executable basename exceeds 64 characters after normalization")
        return normalized


def normalize_domain(value):
    value = idna.encode(value.removesuffix("."), uts46=True, std3_rules=True).decode("ascii")
    labels = value.split(".")
    if (len(value) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError("Expected DNS domain, without URL or IP")
    return value


class DomainRule(Closed):
    id: UUID
    domain: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    include_subdomains: StrictBool = True
    action: Literal["allow", "block", "category"]
    category: Category = "uncategorized"
    reason: Reason | None = None

    @field_validator("domain")
    @classmethod
    def domain_only(cls, value):
        return normalize_domain(value)

    @model_validator(mode="after")
    def assigned_category(self):
        if self.action == "category" and self.category == "uncategorized":
            raise ValueError("Choose a category for this domain")
        return self


class GroupBudget(Closed):
    group_id: ShortText
    daily_limit_sec: Seconds | None


class SafeSearch(Closed):
    enabled: StrictBool = True
    providers: Annotated[list[Literal["google", "bing", "youtube"]], Field(max_length=3)] = Field(
        default_factory=lambda: ["google", "bing", "youtube"],
    )


class Warnings(Closed):
    thresholds_sec: Annotated[list[Seconds], Field(max_length=10)] = Field(
        default_factory=lambda: [600, 300, 60],
    )
    grace_mode: Literal["within_quota", "after_quota", "disabled"] = "within_quota"
    grace_duration_sec: Literal[0, 60] = 60


class FilterSettings(Closed):
    default_app_action: Literal["allow", "block"] = "allow"
    block_doh: StrictBool = True
    doh_endpoints: Annotated[list[str], Field(max_length=30)] = Field(default_factory=list)
    verified_schools: Annotated[list[str], Field(max_length=30)] = Field(default_factory=list)

    @field_validator("doh_endpoints", "verified_schools")
    @classmethod
    def normalized_domains(cls, values):
        return sorted({normalize_domain(value) for value in values})


class CategoryWindow(Closed):
    start_slot: Annotated[int, Field(strict=True, ge=0, le=47)]
    end_slot: Annotated[int, Field(strict=True, ge=1, le=48)]

    @model_validator(mode="after")
    def ordered(self):
        if self.start_slot >= self.end_slot:
            raise ValueError("The category window must end after it starts")
        return self


class AccessSettings(Closed):
    preset: ProfilePreset | None = None
    category_filter_enabled: StrictBool = True
    category_actions: dict[KnownCategory, Literal["allow", "timed", "block"]] = Field(default_factory=dict)
    category_windows: dict[Category, CategoryWindow] = Field(default_factory=dict, exclude_if=lambda windows: not windows)
    study: CategoryWindow | Literal["shared_schedule"] | None = Field(
        default=None, exclude_if=lambda value: value is None)


class PresetChange(Closed):
    preset: ProfilePreset


class PolicyDraft(Closed):
    timezone: Annotated[str, StringConstraints(min_length=1, max_length=80)]
    quota: Quota
    schedule: SlotMatrix
    application_rules: Annotated[list[AppRule], Field(max_length=200)] = Field(default_factory=list)
    domain_rules: Annotated[list[DomainRule], Field(max_length=200)] = Field(default_factory=list)
    group_budgets: Annotated[list[GroupBudget], Field(max_length=50)] = Field(default_factory=list)
    safesearch: SafeSearch = Field(default_factory=SafeSearch)
    warnings: Warnings = Field(default_factory=Warnings)
    f2: FilterSettings | None = None
    default_unknown_domain_action: Literal["block_with_review", "allow", "timed"] = "block_with_review"
    access: AccessSettings | None = None

    @model_validator(mode="after")
    def study_has_limit(self):
        if self.access and self.access.study is not None and not any(
                group.group_id == "education" and group.daily_limit_sec is not None for group in self.group_budgets):
            raise ValueError("Set a daily education limit before enabling separate study")
        return self

    @field_validator("timezone")
    @classmethod
    def timezone_exists(cls, value):
        return valid_timezone(value)


class PolicyAck(Closed):
    version: Version
    digest: HexDigest
    result: Literal["applied", "failed"]


# Response contracts are also used by the signed-policy verifier.
class SignedAppRule(AppRule):
    actor: UUID


class SignedDomainRule(DomainRule):
    actor: UUID


class Freshness(Closed):
    max_offline_sec: Literal[259200]
    behavior: Literal["fail_open"]


class PermanentException(Closed):
    kind: Literal["application", "domain"]
    subject: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    source: ShortText


class PolicyPayload(PolicyDraft):
    policy_id: UUID
    child_id: UUID
    version: Version
    issued_at: str
    effective_at: str
    freshness: Freshness
    application_rules: Annotated[list[SignedAppRule], Field(max_length=200)]
    domain_rules: Annotated[list[SignedDomainRule], Field(max_length=200)]
    offline_grant_refs: Annotated[list[UUID], Field(max_length=100)]
    permanent_exceptions: Annotated[list[PermanentException], Field(max_length=100)]

    @field_validator("issued_at", "effective_at")
    @classmethod
    def valid_utc_timestamp(cls, value):
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if utc_text(parsed.timestamp()) != value:
            raise ValueError("Expected a canonical UTC timestamp")
        return value

    @model_validator(mode="after")
    def validate_time_order(self):
        if self.effective_at < self.issued_at:
            raise ValueError("Policy cannot take effect before issue")
        return self


class PolicyEnvelope(Closed):
    schema_version: Literal[1]
    device_id: UUID
    credential_epoch: Version
    key_id: UUID
    payload: PolicyPayload
    mac: SecretToken


class PolicyView(Closed):
    digest: HexDigest
    payload: PolicyPayload


class RevisionView(Closed):
    policy_id: UUID
    version: Version
    digest: HexDigest
    created_at: str
    effective_at: str


class ChildViewResponse(Closed):
    id: UUID
    nickname: ShortText
    age_band: AgeBand
    timezone: str
    lifecycle: Literal["active", "deleting"]


class DeviceViewResponse(Closed):
    id: UUID
    child_id: UUID
    status: Literal["active", "revoked"]
    enrolled_at: str
    last_seen: str | None
    current_policy_version: int


class DeviceTokens(Closed):
    device_id: UUID
    token_type: Literal["Bearer"]
    access_token: SecretToken
    refresh_token: SecretToken
    access_expires_at: str
    refresh_expires_at: str


class PolicyKey(Closed):
    key_id: UUID
    key: SecretToken


class EnrollmentResult(DeviceTokens):
    child_id: UUID
    credential_epoch: Version
    policy_key: PolicyKey


class EnrollmentCode(Closed):
    code: str
    expires_at: str


class UserView(Closed):
    user_id: UUID
    role: Literal["parent", "child-view", "admin"]
    child_scope_id: UUID | None
    expires_at: str


class SessionView(UserView):
    csrf_token: SecretToken

