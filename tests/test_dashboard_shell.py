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

    assert "overview-shortcuts" not in response.text
    assert {"overviewProfile", "overviewDate", "overviewPresence", "overviewLastSync", "overviewVersion"} <= markup.ids.keys()
    for lane in ("pendingRequestTitle", "requestHistoryTitle", "taskListTitle", "submittedTaskTitle", "rewardHistoryTitle"):
        assert markup.ids[lane][0] == "h2"
    assert len(markup.destinations) == 12
    assert all(href[1:] in markup.ids for _, href in markup.destinations)


def test_today_categories_have_two_named_sections_for_each_role(client):
    markup = DashboardMarkup()
    markup.feed(client.get("/").text)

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


def test_overview_study_quota_note_starts_hidden(client):
    response = client.get("/")
    markup = DashboardMarkup()
    markup.feed(response.text)

    tag, attrs = markup.ids["studyRemainingNote"]
    assert tag == "p"
    assert "hidden" in attrs
    assert "Học tập sử dụng hạn mức riêng</p>" in response.text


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
