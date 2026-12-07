from html.parser import HTMLParser


class DashboardMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = {}
        self.destinations = []
        self.action_links = []
        self.form_controls = {}
        self.active_form = None

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == "form":
            self.active_form = attrs.get("id")
            if self.active_form:
                self.form_controls[self.active_form] = []
        if self.active_form and tag in {"button", "input", "select"}:
            self.form_controls[self.active_form].append((tag, attrs))
        if element_id := attrs.get("id"):
            assert element_id not in self.ids, f"Duplicate dashboard ID: {element_id}"
            self.ids[element_id] = (tag, attrs)
        classes = attrs.get("class", "").split()
        if tag == "a" and "nav-item" in classes:
            self.destinations.append((attrs["data-destination"], attrs["href"]))
        if "action-link" in classes:
            self.action_links.append((tag, attrs))


    def handle_endtag(self, tag):
        if tag == "form":
            self.active_form = None


def test_dashboard_shell_and_legacy_destinations(client):
    root, alias = (client.get(path) for path in ("/", "/f1"))
    assert root.status_code == alias.status_code == 200
    assert root.content == alias.content
    markup = DashboardMarkup()
    markup.feed(root.text)
    assert markup.destinations == [
        ("overview", "#overview"),
        ("time", "#controls"),
        ("applications", "#applicationPanel"),
        ("filtering", "#filterPanel"),
        ("reports", "#reports"),
        ("requests", "#requests"),
        ("tasks", "#tasksPanel"),
        ("remote", "#remotePanel"),
        ("devices", "#devices"),
        ("profiles", "#profiles"),
        ("audit", "#changes"),
        ("security", "#security"),
    ]
    assert all(href[1:] in markup.ids for _, href in markup.destinations)
    assert "privacy" in markup.ids
    assert "hidden" in markup.ids["parentLayout"][1]
    assert "hidden" in markup.ids["startChildView"][1]
    assert "hidden" in markup.ids["parentSecurityLink"][1]
    assert markup.ids["sidebarDrawer"][0] == "dialog"
    assert markup.ids["openSidebar"][1]["aria-controls"] == "sidebarDrawer"


def test_parent_overview_and_workspaces_keep_their_controls(client):
    response = client.get("/")
    markup = DashboardMarkup()
    markup.feed(response.text)
    ids = markup.ids

    assert "overview-shortcuts" not in response.text
    assert {"overviewProfile", "overviewDate", "overviewPresence", "overviewLastSync", "overviewVersion",
            "overviewWeek", "overviewBlocks", "recentRequests", "studySeparate", "studyStart", "studyEnd",
            "dailyChart", "weeklyChart", "groupDuration", "domainAllowlist", "domainBlocklist",
            "falseBlockRequests", "rewardHistoryCards"} <= ids.keys()
    assert "gamesRemaining" not in ids
    assert "hidden" in ids["overviewData"][1]
    assert ids["studyRemainingNote"][0] == "p"
    assert "hidden" in ids["studyRemainingNote"][1]
    assert "Học tập sử dụng hạn mức riêng</p>" in response.text

    for tag, controls in {
        "form": ("quotaForm", "groupQuotaForm", "appForm", "domainForm", "requestDecisionForm",
                 "taskForm", "pairForm", "editProfile", "totpVerify"),
        "h2": ("pendingRequestTitle", "requestHistoryTitle", "taskListTitle", "submittedTaskTitle",
               "rewardHistoryTitle"),
        "table": ("schedule",),
        "select": ("scheduleView", "remoteDevice"),
        "dialog": ("appDialog", "requestDialog"),
    }.items():
        for control in controls:
            assert ids[control][0] == tag, control

    for control in ("scopeStatus", "quotaSaveState", "scheduleSaveState", "appSaveState", "appDialogState",
                    "reportStatusText", "requestStatusText", "taskStatusText", "taskCreateStatus",
                    "remoteDeviceStatus", "pauseResult", "totpStatus", "deletionStatus", "auditStatus"):
        assert ids[control][1]["role"] == "status", control
    for toggle in ("safeGoogle", "safeBing", "safeYouTube", "blockDoh"):
        assert ids[toggle][1]["role"] == "switch", toggle

    assert ids["balances"][1]["aria-labelledby"] == "quotaBalancesTitle"
    assert ids["schools"][1]["aria-describedby"] == "schoolsHelp"
    assert "required" not in ids["education"][1]
    assert "src" not in ids["totpQr"][1]
    assert "totpSecret" not in ids
    assert "disabled" in ids["deleteProfile"][1]


def test_child_dashboard_entry_points_and_category_sections(client):
    markup = DashboardMarkup()
    markup.feed(client.get("/").text)
    ids = markup.ids
    assert {"childRing", "childDate", "childStats", "childApps", "childNoticePanel", "childReportSlot"} <= ids.keys()
    assert ids["childPrivacyLink"][1]["href"] == "#childPrivacy"
    assert ids["falseBlock"][0] == "form"
    assert ids["childQuickActions"][1]["role"] == "group"
    assert ids["childQuickActions"][1]["aria-label"] == "Thao tác nhanh"
    assert ids["moreTime"][0] == "button"
    for action, destination in (("childReportMistake", "childRequestsPanel"), ("childReportShortcut", "reports"),
                                ("childInboxShortcut", "childResponses")):
        tag, attrs = ids[action]
        assert tag == "a"
        assert attrs["href"] == "#" + destination
        assert destination in ids
    assert ids["childResponses"][0] == "section"
    assert ids["childResponses"][1]["aria-labelledby"] == "childResponsesTitle"
    assert ids["childRequestsPanel"][1]["aria-labelledby"] == "childRequestsTitle"
    assert ids["childHistory"][1]["role"] == "list"
    assert ids["childRuleQuota"][0] == "dl"
    assert ids["themeToggle"][0] == "button"
    assert ids["themeToggle"][1]["aria-pressed"] == "false"
    for field in ("childRequestResult", "falseBlockResult", "childAuditStatus", "childHistoryStatus"):
        assert ids[field][1]["role"] == "status"

    for prefix in ("overview", "child"):
        tag, attrs = markup.ids[f"{prefix}Categories"]
        assert tag == "section"
        assert "category-panel" in attrs["class"].split()
        assert markup.ids[f"{prefix}AllowedTitle"][0] == "h2"
        assert markup.ids[f"{prefix}BlockedTitle"][0] == "h2"
    assert "hidden" in markup.ids["childCategories"][1]


def test_existing_dashboard_assets_and_privacy_routes(client):
    assert client.get("/dashboard.js").headers["content-type"].startswith("text/javascript")
    parent = client.get("/privacy")
    child = client.get("/privacy/child")
    assert parent.status_code == child.status_code == 200
    assert all(response.headers["content-type"].startswith("text/plain") for response in (parent, child))
    assert parent.content != child.content


def test_dashboard_pairing_and_offline_budget_buttons_submit_their_forms(client):
    markup = DashboardMarkup()
    markup.feed(client.get("/").text)

    offline = markup.form_controls["offlineForm"]
    assert {attrs.get("id") for tag, attrs in offline if tag in {"input", "select"}} == {
        "device", "offlineDay", "offlineMinutes", "offlineGroup",
    }
    assert [attrs.get("type") for tag, attrs in offline if tag == "button"] == ["submit"]

    pairing = markup.form_controls["pairForm"]
    assert [
        (attrs.get("type"), "required" in attrs) for tag, attrs in pairing if tag == "input"
    ] == [("checkbox", True)]
    assert [
        (attrs.get("id"), attrs.get("type")) for tag, attrs in pairing if tag == "button"
    ] == [("createPairCode", "submit")]


def test_dashboard_action_links_keep_navigation_and_download_semantics(client):
    markup = DashboardMarkup()
    markup.feed(client.get("/").text)

    assert all(tag == "a" and "role" not in attrs for tag, attrs in markup.action_links)
    destinations = {attrs["href"] for _, attrs in markup.action_links if "href" in attrs}
    assert {"#requests", "#reports", "/privacy", "/privacy/child"} <= destinations
    assert all(href[1:] in markup.ids for href in destinations if href.startswith("#"))

    tag, attrs = markup.ids["downloadCsv"]
    assert tag == "a"
    assert "action-link" in attrs["class"].split()
    assert "download" in attrs


def test_dashboard_nordic_winter_mode_shell_and_snow_controller(client):
    html_response = client.get("/")
    assert html_response.status_code == 200
    html = html_response.text
    markup = DashboardMarkup()
    markup.feed(html)

    tag, attrs = markup.ids["seasonToggle"]
    assert tag == "button"
    assert attrs["type"] == "button"
    assert attrs["aria-pressed"] == "false"
    assert "icon-button" in attrs["class"].split()
    assert html.index('id="seasonToggle"') < html.index('id="themeToggle"')

    symbol_tag, _ = markup.ids["icon-snowflake"]
    assert symbol_tag == "symbol"
    assert '<symbol id="icon-snowflake"' in html
    for art_id in (
        "art-festive-tree",
        "art-festive-bell",
        "art-festive-stocking",
        "art-festive-hat",
        "art-festive-baubles",
        "art-festive-holly",
        "art-festive-flake",
        "art-text-merry-christmas",
        "art-text-happy-holidays",
        "art-text-winter-season",
        "art-text-best-wishes",
        "art-text-merry-stacked",
        "art-banner-holidays",
        "art-tag-frame",
    ):
        art_tag, _ = markup.ids[art_id]
        assert art_tag == "symbol", art_id
        assert f'<symbol id="{art_id}"' in html, art_id
    for marker in (
        "festive-art",
        "festive-login-stage",
        "festive-banner-decor",
        "sidebar-festive-card",
        'name="color-scheme"',
        "--art-snow",
        "ogk-season",
        "seasonPreference",
        "[data-season=christmas]",
        "[data-theme=dark][data-season=christmas]",
    ):
        assert marker in html, marker
    assert "backdrop-filter" not in html

    js_response = client.get("/dashboard.js")
    assert js_response.status_code == 200
    js = js_response.text
    for expected in (
        "festiveSnowCanvas",
        "--festive-gold",
        "drawStar4",
        "prefers-reduced-motion",
        "visibilitychange",
        "requestAnimationFrame",
        "cancelAnimationFrame",
    ):
        assert expected in js, expected
    for emoji in ("🎄", "❄️", "🎅", "🎁", "⛄"):
        assert emoji not in html and emoji not in js
