"""Decisions over the agent's already verified policy payload."""
import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from publicsuffixlist import PublicSuffixList

from server.app.policy import study_setting
from server.app.schemas import normalize_domain


CATEGORY_NAMES = {
    "education": "giáo dục",
    "entertainment": "giải trí",
    "social": "mạng xã hội",
    "games": "trò chơi",
    "age_inappropriate": "không phù hợp lứa tuổi",
    "adult": "nội dung người lớn",
    "gambling": "cờ bạc",
    "violence": "bạo lực",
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
# Parts of the Windows shell that run as the child (Widgets board, Start, Search, the touch
# keyboard, the WebView2 runtime used by Widgets). They are not apps a parent allows or blocks:
# terminating them only makes Windows restart them, so the child board kept receiving new block
# notices. Exempt only when the image lies in Windows' own install locations (see
# activity_windows.system_component_image), so a renamed copy elsewhere is still enforced.
SHELL_COMPONENT_APPS = frozenset({
    "widgets.exe", "widgetservice.exe", "widgetboard.exe", "msedgewebview2.exe",
    "searchhost.exe", "searchapp.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
    "shellhost.exe", "textinputhost.exe", "lockapp.exe", "runtimebroker.exe",
    "applicationframehost.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe",
    "backgroundtaskhost.exe", "smartscreen.exe", "useroobebroker.exe", "systemsettingsbroker.exe",
})
SAFETY_APPS = SAFETY_APPS | SHELL_COMPONENT_APPS
APP_GROUPS = {
    "scratch.exe": "education", "scratch 3.exe": "education", "geogebra.exe": "education",
    "tuxmath.exe": "education", "tuxtype.exe": "education",
    "minecraft.exe": "games", "minecraftlauncher.exe": "games",
    "robloxplayerbeta.exe": "games", "steam.exe": "games",
}
SCHOOL_BROWSERS = frozenset({"chrome.exe", "msedge.exe", "firefox.exe"})
STUDY_EXCLUDED_BROWSERS = SCHOOL_BROWSERS | {"brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe",
                                            "waterfox.exe", "librewolf.exe", "chromium.exe", "tor.exe"}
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


def approved_study_rule(rule):
    return (rule and rule.get("action") == "allow" and rule.get("group_id") == "education"
            and rule.get("sha256") and rule["name"] not in STUDY_EXCLUDED_BROWSERS | SAFETY_APPS)


def approved_study_app(policy, name, sha256):
    rule = app_rule(policy["application_rules"], name, sha256)
    return bool(sha256 and approved_study_rule(rule) and name not in STUDY_EXCLUDED_BROWSERS | SAFETY_APPS)


def study_slot_open(policy, weekday, slot):
    window = study_setting(policy)
    return (window is not None and policy["schedule"]["days"][weekday][slot]
            and (window == "shared_schedule" or window["start_slot"] <= slot < window["end_slot"]))


def study_access_open(policy, stamp, *, include_web=False):
    if study_setting(policy) is None:
        return False
    local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
    rules = policy["application_rules"]
    blocked_hashes = {rule.get("sha256") for rule in rules if rule["action"] == "block"}
    return (study_slot_open(policy, local.weekday(), local.hour * 2 + local.minute // 30)
            and any(group["group_id"] == "education" and (group["daily_limit_sec"] or 0) > 0
                    for group in policy["group_budgets"])
            and (include_web or any(approved_study_rule(rule) and rule["sha256"] not in blocked_hashes
                                    for rule in rules)))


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
    timed: bool = False


def parent_rule(rule, identifier, category="uncategorized"):
    action = rule.get("action", "allow")
    reason = rule.get("reason") or ("Phụ huynh đã giới hạn mục này." if action == "block"
                                    else "Phụ huynh cho phép mục này.")
    return Decision(action, reason, identifier, "Phụ huynh", category)


def decide_app(policy, name, sha256, protected=True, *, stamp=None):
    """`protected` is False when the image lies outside Windows or the agent's own runtime,
    so a renamed copy (game.exe -> explorer.exe) cannot borrow the safety exemption."""
    if (protected and name in SAFETY_APPS) or any(
            entry["kind"] == "application" and entry["subject"] == name
            for entry in policy.get("permanent_exceptions", ())):
        return Decision("allow", "Ứng dụng thiết yếu.", "An toàn Windows")
    rule = app_rule(policy["application_rules"], name, sha256)
    if rule:
        return parent_rule(rule, f"Quy tắc ứng dụng {rule['name']}")
    preset = (policy.get("access") or {}).get("preset")
    group = APP_GROUPS.get(name)
    if group == "games" and (
        preset == "strict" or (preset == "balanced" and stamp is not None and
                                datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"])).weekday() < 5)
    ):
        reason = "Chế độ Chặt chẽ chặn trò chơi." if preset == "strict" else "Trò chơi chỉ được mở vào cuối tuần."
        return Decision("block", reason, "Chế độ hồ sơ", "Phụ huynh")
    if (policy.get("f2") or {}).get("default_app_action") == "block":
        if preset == "strict" and (group == "education" or name in SCHOOL_BROWSERS):
            return Decision("allow", "Ứng dụng học tập hoặc trình duyệt học tập.", "Chế độ hồ sơ")
        return Decision("block", "Ứng dụng chưa được phụ huynh cho phép.", "Danh sách cho phép", "Phụ huynh")
    return Decision("allow", "Ứng dụng được phép theo mặc định.", "Ứng dụng mặc định")


def load_catalog(path=Path(__file__).with_name("domain_catalog.csv")):
    with path.open(encoding="utf-8", newline="") as stream:
        return {normalize_domain(row["domain"]): row["category"] for row in csv.DictReader(stream)}


def catalog_category(catalog, parents):
    return next((catalog[name] for name in parents if name in catalog), "uncategorized")


def match_domain_rule(rules, parents):
    return next((rules[name] for index, name in enumerate(parents)
                 if name in rules and (index == 0 or rules[name]["include_subdomains"])), None)


def category_action(policy, category):
    access = policy.get("access") or {}
    if not access.get("category_filter_enabled", True):
        return "allow"
    if category == "uncategorized":
        action = policy["default_unknown_domain_action"]
        return "block" if action == "block_with_review" else action
    defaults = {"education": "allow", "entertainment": "timed", "games": "timed"}
    return access.get("category_actions", {}).get(category, defaults.get(category, "block"))


def category_budget_group(category):
    return category if category in {"games", "education"} else None


def category_slot_open(policy, category, weekday, slot):
    access = policy.get("access") or {}
    if category == "games" and access.get("preset") == "balanced" and weekday < 5:
        return False
    window = access.get("category_windows", {}).get(category)
    within_window = window is None or window["start_slot"] <= slot < window["end_slot"]
    return within_window and policy["schedule"]["days"][weekday][slot]


def decide_category(policy, category, stamp, quota):
    access = policy.get("access") or {}
    if not access.get("category_filter_enabled", True):
        return Decision("allow", "Phụ huynh đã tắt bộ lọc theo danh mục.", "Danh mục website",
                        "Phụ huynh", category)
    action = category_action(policy, category)
    if action == "allow":
        return Decision("allow", f"Cho phép nhóm {CATEGORY_NAMES[category]}.",
                        "Danh mục website", category=category)
    if action == "timed":
        local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
        if category == "games" and access.get("preset") == "balanced" and local.weekday() < 5:
            return Decision("block", "Trò chơi chỉ được mở vào cuối tuần.", "Chế độ hồ sơ",
                            "Phụ huynh", category)
        slot = local.hour * 2 + local.minute // 30
        if category_slot_open(policy, category, local.weekday(), slot) and quota(category_budget_group(category)):
            return Decision("allow", "Đang trong thời gian được phép.", "Lịch và hạn mức",
                            "Phụ huynh", category, timed=True)
        return Decision("block", "Đã ngoài lịch hoặc không còn thời gian sử dụng.", "Lịch và hạn mức",
                        "Phụ huynh", category)
    return Decision("block", f"Trang thuộc nhóm {CATEGORY_NAMES[category]}.",
                    "Danh mục website", category=category)


class DomainFilter:
    def __init__(self, catalog, service_domain=None):
        self.catalog = catalog
        self.service_domain = service_domain

    def study_site(self, policy, domain, stamp):
        if not domain or domain == self.service_domain:
            return False
        parents = tuple(suffixes(domain))
        rules = {rule["domain"]: rule for rule in policy["domain_rules"]}
        rule = match_domain_rule(rules, parents)
        if rule and rule["action"] == "block":
            return False
        category = rule["category"] if rule and rule["action"] == "category" else catalog_category(self.catalog, parents)
        schools = (policy.get("f2") or {}).get("verified_schools", ())
        if category != "education" and not any(parent in schools for parent in parents):
            return False
        return self.decide(policy, domain, stamp, lambda _: True).action in {"allow", "rewrite"}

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
        category = catalog_category(self.catalog, parents)
        explicit = None
        rule = match_domain_rule(rules, parents)
        if rule and rule["action"] == "category":
            category = rule["category"]
        elif rule:
            explicit = parent_rule(rule, f"Quy tắc tên miền {rule['domain']}", rule["category"])
            if explicit.action == "block":
                return explicit
        access = policy.get("access") or {}
        search = policy["safesearch"]
        if search["enabled"]:
            for provider in search["providers"]:
                target, domains = SAFE_SEARCH[provider]
                if domain == target:
                    return Decision("allow", "Đích phân giải của chế độ tìm kiếm an toàn.",
                                    f"SafeSearch {provider}", category=category)
                if domain in domains:
                    timed = False
                    if explicit is None and (provider == "youtube" or category != "uncategorized"
                                             or access.get("preset") == "strict"
                                             or policy["default_unknown_domain_action"] == "timed"):
                        search_category = "entertainment" if provider == "youtube" and category == "uncategorized" else category
                        limit = decide_category(policy, search_category, stamp, quota)
                        if limit.action == "block":
                            return limit
                        timed = limit.timed
                    return Decision("rewrite", "Chế độ tìm kiếm an toàn.", f"SafeSearch {provider}",
                                    category=category, target=target, timed=timed)
        return explicit or decide_category(policy, category, stamp, quota)
