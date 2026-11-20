"""Decisions over the agent's already verified policy payload."""
import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from publicsuffixlist import PublicSuffixList

from server.app.schemas import normalize_domain


CATEGORY_NAMES = {
    "education": "giáo dục",
    "entertainment": "giải trí",
    "social": "mạng xã hội",
    "games": "trò chơi",
    "age_inappropriate": "không phù hợp lứa tuổi",
    "uncategorized": "chưa phân loại",
}
SAFETY_DOMAINS = frozenset({"tongdai111.vn", "canhsatpccc.gov.vn"})
DOH_ENDPOINTS = frozenset({
    "dns.google", "cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com",
    "dns.adguard-dns.com", "mozilla.cloudflare-dns.com", "one.one.one.one",
    "dns.nextdns.io", "dns0.eu", "doh.cleanbrowsing.org", "family.cloudflare-dns.com",
    "security.cloudflare-dns.com", "chrome.cloudflare-dns.com",
})
DOH_CANARY = "use-application-dns.net"
SAFETY_APPS = frozenset({
    "csrss.exe", "ctfmon.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe",
    "lsass.exe", "logonui.exe", "registry.exe", "services.exe", "sihost.exe",
    "smss.exe", "svchost.exe", "system.exe", "taskmgr.exe", "userinit.exe",
    "wininit.exe", "winlogon.exe", "wudfhost.exe", "python.exe", "pythonw.exe",
    "securityhealthsystray.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe",
})
APP_GROUPS = {
    "scratch.exe": "education", "scratch 3.exe": "education", "geogebra.exe": "education",
    "tuxmath.exe": "education", "tuxtype.exe": "education",
    "minecraft.exe": "games", "minecraftlauncher.exe": "games",
    "robloxplayerbeta.exe": "games", "steam.exe": "games",
}
SAFE_SEARCH = {
    "google": ("forcesafesearch.google.com", frozenset({
        "www.google.com", "google.com", "www.google.com.vn", "google.com.vn",
    })),
    "bing": ("strict.bing.com", frozenset({"www.bing.com", "bing.com"})),
    "youtube": ("restrict.youtube.com", frozenset({
        "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
        "youtube.googleapis.com", "www.youtube-nocookie.com",
    })),
}

_SUFFIXES = PublicSuffixList()


def event_domain(domain):
    return _SUFFIXES.privatesuffix(domain)


def suffixes(domain):
    labels = domain.split(".")
    for start in range(len(labels) - 1):
        yield ".".join(labels[start:])


def app_rule(rules, name, sha256):
    matches = [rule for rule in rules if sha256 and rule.get("sha256") == sha256]
    if not matches:
        matches = [rule for rule in rules if not rule.get("sha256") and rule["name"] == name]
    return next((rule for rule in matches if rule.get("action") == "block"),
                matches[0] if matches else None)


def app_group(rules, name, sha256):
    rule = app_rule(rules, name, sha256)
    return (rule or {}).get("group_id") or APP_GROUPS.get(name)


def school_or_safety(policy, parents):
    schools = (policy.get("f2") or {}).get("verified_schools", ())
    return any(candidate in SAFETY_DOMAINS or candidate in schools for candidate in parents) or any(
        entry["kind"] == "domain" and entry["subject"] in parents
        for entry in policy.get("permanent_exceptions", ()))


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str
    rule: str
    actor: str = "Mặc định hệ thống"
    category: str = "uncategorized"
    target: str | None = None


def parent_rule(rule, identifier, category="uncategorized"):
    action = rule.get("action", "allow")
    reason = rule.get("reason") or ("Phụ huynh đã giới hạn mục này." if action == "block"
                                    else "Phụ huynh cho phép mục này.")
    return Decision(action, reason, identifier, "Phụ huynh", category)


def decide_app(policy, name, sha256, protected=True):
    """`protected` is False when the image lies outside Windows or the agent's own runtime,
    so a renamed copy (game.exe -> explorer.exe) cannot borrow the safety exemption."""
    if (protected and name in SAFETY_APPS) or any(
            entry["kind"] == "application" and entry["subject"] == name
            for entry in policy.get("permanent_exceptions", ())):
        return Decision("allow", "Ứng dụng thiết yếu.", "An toàn Windows")
    rule = app_rule(policy["application_rules"], name, sha256)
    if rule:
        return parent_rule(rule, f"Quy tắc ứng dụng {rule['name']}")
    if (policy.get("f2") or {}).get("default_app_action") == "block":
        return Decision("block", "Ứng dụng chưa được phụ huynh cho phép.", "Danh sách cho phép", "Phụ huynh")
    return Decision("allow", "Ứng dụng được phép theo mặc định.", "Ứng dụng mặc định")


def load_catalog(path=Path(__file__).with_name("domain_catalog.csv")):
    with path.open(encoding="utf-8", newline="") as stream:
        return {normalize_domain(row["domain"]): row["category"] for row in csv.DictReader(stream)}


class DomainFilter:
    def __init__(self, catalog, service_domain=None):
        self.catalog = catalog
        self.service_domain = service_domain

    def decide(self, policy, domain, stamp, quota):
        parents = tuple(suffixes(domain))
        if domain == self.service_domain or school_or_safety(policy, parents):
            return Decision("allow", "Tài nguyên thiết yếu đã được miễn lọc.", "Ngoại lệ an toàn")
        f2 = policy.get("f2") or {}
        if f2.get("block_doh", True):
            endpoints = DOH_ENDPOINTS | set(f2.get("doh_endpoints", ()))
            if domain == DOH_CANARY or any(candidate in endpoints for candidate in parents):
                return Decision("block", "Quy tắc DNS bảo vệ bộ lọc.", "Điểm cuối DoH",
                                "Phụ huynh" if f2.get("doh_endpoints") and
                                any(candidate in f2["doh_endpoints"] for candidate in parents)
                                else "Mặc định hệ thống")
        rules = {r["domain"]: r for r in policy["domain_rules"]}
        category = next((self.catalog[name] for name in parents if name in self.catalog), "uncategorized")
        explicit = None
        for name in parents:
            rule = rules.get(name)
            if rule and (name == domain or rule["include_subdomains"]):
                explicit = parent_rule(rule, f"Quy tắc tên miền {name}", rule["category"])
                if explicit.action == "block":
                    return explicit
                break
        search = policy["safesearch"]
        if search["enabled"]:
            for provider in search["providers"]:
                target, domains = SAFE_SEARCH[provider]
                if domain == target:
                    return Decision("allow", "Đích phân giải của chế độ tìm kiếm an toàn.",
                                    f"SafeSearch {provider}", category=category)
                if domain in domains:
                    if provider == "youtube" and explicit is None:
                        limit = self.timed_access(policy, stamp, quota, "entertainment")
                        if limit.action == "block":
                            return limit
                    return Decision("rewrite", "Chế độ tìm kiếm an toàn.", f"SafeSearch {provider}",
                                    category=category, target=target)
        if explicit:
            return explicit
        if category == "education":
            return Decision("allow", "Tài nguyên học tập.", "Danh mục 6–11 tuổi", category=category)
        if category in {"entertainment", "games"}:
            return self.timed_access(policy, stamp, quota, category)
        if category == "uncategorized" and policy["default_unknown_domain_action"] == "allow":
            return Decision("allow", "Phụ huynh cho phép trang chưa phân loại.", "Trang chưa phân loại",
                            "Phụ huynh", category)
        return Decision("block", f"Trang thuộc nhóm {CATEGORY_NAMES[category]}.",
                        "Danh mục 6–11 tuổi", category=category)


    @staticmethod
    def timed_access(policy, stamp, quota, category):
        local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
        scheduled = policy["schedule"]["days"][local.weekday()][local.hour * 2 + local.minute // 30]
        group = "games" if category == "games" else None
        if scheduled and quota(group):
            return Decision("allow", "Đang trong thời gian được phép.", "Lịch và ngân sách",
                            "Phụ huynh", category)
        return Decision("block", "Đã ngoài lịch hoặc không còn ngân sách trên máy.",
                        "Lịch và ngân sách", "Phụ huynh", category)
