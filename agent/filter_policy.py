"""Decisions over the agent's already verified policy payload."""
from dataclasses import dataclass
from pathlib import Path

import _ogk_rust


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

def event_domain(domain):
    return _ogk_rust.psl_privatesuffix(domain)


def suffixes(domain):
    return _ogk_rust.fp_suffixes(domain)


def app_rule(rules, name, sha256):
    return _ogk_rust.fp_app_rule(rules, name, sha256)


def app_group(rules, name, sha256):
    return _ogk_rust.fp_app_group(rules, name, sha256)


def approved_study_rule(rule):
    return _ogk_rust.fp_approved_study_rule(rule)


def approved_study_app(policy, name, sha256):
    return _ogk_rust.fp_approved_study_app(policy, name, sha256)


def study_slot_open(policy, weekday, slot):
    return _ogk_rust.fp_study_slot_open(policy, weekday, slot)


def study_access_open(policy, stamp, *, include_web=False):
    return _ogk_rust.fp_study_access_open(policy, stamp, include_web=include_web)


def school_or_safety(policy, parents):
    return _ogk_rust.fp_school_or_safety(policy, parents)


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
    return _ogk_rust.fp_parent_rule(rule, identifier, category)


def decide_app(policy, name, sha256, protected=True, *, stamp=None):
    return _ogk_rust.fp_decide_app(policy, name, sha256, protected, stamp=stamp)


def load_catalog(path=Path(__file__).with_name("domain_catalog.csv")):
    return _ogk_rust.fp_load_catalog(path)


def catalog_category(catalog, parents):
    return _ogk_rust.fp_catalog_category(catalog, parents)


def match_domain_rule(rules, parents):
    return _ogk_rust.fp_match_domain_rule(rules, parents)


def category_action(policy, category):
    return _ogk_rust.fp_category_action(policy, category)


def category_budget_group(category):
    return _ogk_rust.fp_category_budget_group(category)


def category_slot_open(policy, category, weekday, slot):
    return _ogk_rust.fp_category_slot_open(policy, category, weekday, slot)


def decide_category(policy, category, stamp, quota):
    return _ogk_rust.fp_decide_category(policy, category, stamp, quota)


class DomainFilter:
    def __init__(self, catalog, service_domain=None):
        _ogk_rust.fp_domain_filter_init(self, catalog, service_domain)

    def study_site(self, policy, domain, stamp):
        return _ogk_rust.fp_domain_filter_study_site(self, policy, domain, stamp)

    def decide(self, policy, domain, stamp, quota):
        return _ogk_rust.fp_domain_filter_decide(self, policy, domain, stamp, quota)
