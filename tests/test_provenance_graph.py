"""C2 Attribute Provenance Graph: field/endpoint classification, seeding from
UI-walk inventories (names only), agent edits, scoring and isolation."""
import json
import os

import provenance_graph as P


def _inv(walk_id, pages, identity="staff1"):
    return {"schema_version": 4, "walk_id": walk_id, "identity_label": identity,
            "start_url": "http://127.0.0.1:9/", "pages": pages}


def _form_page(url, action, method, fields):
    return {"url": url, "template": url, "inputs": [
        {"name": n, "type": t, "label": "", "form_action": action, "form_method": method}
        for n, t in fields], "api_edges": []}


# ---------------------------------------------------------------- classify

def test_classify_field_attributes():
    assert P.classify_field("email") == "email"
    assert P.classify_field("new_email_address") == "email"
    assert P.classify_field("x", input_type="email") == "email"
    assert P.classify_field("contact", label="E-mail") == "email"
    assert P.classify_field("mobile_number") == "phone"
    assert P.classify_field("x", input_type="tel") == "phone"
    assert P.classify_field("role") == "role"
    assert P.classify_field("is_admin") == "role"
    assert P.classify_field("org_id") == "org"
    assert P.classify_field("tenant") == "org"
    assert P.classify_field("payout_iban") == "payout"
    # never: secrets, unrelated
    assert P.classify_field("password") is None
    assert P.classify_field("display_name") is None
    assert P.classify_field("csrf_token") is None
    assert P.classify_field("email_otp") is None
    assert P.classify_field("newPassword", input_type="text") is None
    # substring look-alikes of secret words must not hide a real attribute
    assert P.classify_field("shipping_email") == "email"
    assert P.classify_field("backupPhone") == "phone"
    assert P.classify_field("orgId") == "org"
    # look-alikes that are NOT identity attributes
    assert P.classify_field("organization_name") is None
    assert P.classify_field("telemetry_opt_in") is None
    assert P.classify_field("bank_name") is None
    assert P.classify_field("admin_notes") is None


def test_update_under_billing_path_is_writer_and_reader(tmp_path):
    g = str(tmp_path / "prov.json")
    inv = _inv("w1", [{"url": "http://h/billing", "inputs": [], "api_edges": [
        {"method": "PUT", "url": "http://h/billing/payout-details", "body_shape": {"json_keys": ["iban"]}},
        {"method": "POST", "url": "http://h/workspace/join", "body_shape": {"json_keys": ["email"]}}]}])
    P.seed_from_inventories([inv], path=g)
    a = P.load(path=g)["attributes"]
    assert [w["endpoint"] for w in a["payout"]["writers"]] == ["http://h/billing/payout-details"]
    assert [r["purpose"] for r in a["payout"]["readers"]] == ["billing"]
    assert a["email"]["writers"] == []                # a POST that USES the value is not a write


def test_slug_addressed_account_writer_is_cross_account(tmp_path):
    g = str(tmp_path / "prov.json")
    inv = _inv("w1", [_form_page("http://h/support/users/jdoe", "http://h/support/users/jdoe/contact", "post",
                                 [("email", "email")])])
    P.seed_from_inventories([inv], path=g)
    assert P.load(path=g)["attributes"]["email"]["writers"][0]["cross_account"] is True
    assert P._cross_account("http://h/users/me/email") is False


def test_reader_purpose_by_endpoint():
    assert P.reader_purpose("http://h/login") == "login"
    assert P.reader_purpose("http://h/auth/sign-in") == "login"
    assert P.reader_purpose("http://h/forgot-password") == "reset"
    assert P.reader_purpose("http://h/account/recover") == "reset"
    assert P.reader_purpose("http://h/otp/request") == "otp-login"
    assert P.reader_purpose("http://h/magic-link") == "otp-login"
    assert P.reader_purpose("http://h/invites/{id}/accept") == "invite"
    assert P.reader_purpose("http://h/billing/payouts") == "billing"
    assert P.reader_purpose("http://h/settings/profile") is None


def test_subsystem_from_path():
    assert P.subsystem("http://h/staff/users/{id}/email") == "staff"
    assert P.subsystem("http://h/admin/x") == "staff"
    assert P.subsystem("http://h/support/tickets") == "staff"
    assert P.subsystem("http://h/api/v1/users/{id}") == "legacy"
    assert P.subsystem("http://h/m/profile") == "mobile"
    assert P.subsystem("http://h/settings/email") == "self-service"
    assert P.subsystem("http://h/signup") == "signup"
    assert P.subsystem("http://h/api/things") == "api"


# ---------------------------------------------------------------- seed

def test_seed_writers_and_readers_from_inventory(tmp_path):
    g = str(tmp_path / "prov.json")
    staff = _inv("w1", [
        _form_page("http://h/staff/users/7", "http://h/staff/users/7/contact", "post",
                   [("email", "email"), ("display_name", "text")]),
    ], identity="staff1")
    user = _inv("w2", [
        _form_page("http://h/login", "http://h/login", "post", [("email", "email"), ("password", "password")]),
        _form_page("http://h/settings", "http://h/settings/email", "post", [("email", "email")]),
        _form_page("http://h/forgot", "http://h/forgot", "post", [("email", "email")]),
    ], identity="user1")
    res = P.seed_from_inventories([staff, user], path=g)
    graph = P.load(path=g)
    email = graph["attributes"]["email"]
    w = {x["endpoint"]: x for x in email["writers"]}
    r = {x["endpoint"]: x for x in email["readers"]}
    assert set(w) == {"http://h/staff/users/{id}/contact", "http://h/settings/email"}
    assert w["http://h/staff/users/{id}/contact"]["subsystem"] == "staff"
    assert w["http://h/staff/users/{id}/contact"]["cross_account"] is True
    assert w["http://h/staff/users/{id}/contact"]["identities"] == ["staff1"]
    assert w["http://h/settings/email"]["identities"] == ["user1"]
    assert w["http://h/settings/email"]["cross_account"] is False
    assert all(x["verification"] == "unknown" and x["source"] == "seed" for x in w.values())
    # login / forgot are READERS, never writers, even though they post an email field
    assert {r[k]["purpose"] for k in r} == {"login", "reset"}
    assert res["writers_added"] == 2 and res["readers_added"] == 2
    # display_name is not an identity attribute; password never appears anywhere
    blob = json.dumps(graph)
    assert "display_name" not in blob and "password" not in blob


def test_seed_uses_api_edges_body_keys(tmp_path):
    g = str(tmp_path / "prov.json")
    inv = _inv("w3", [{"url": "http://h/app", "inputs": [], "api_edges": [
        {"method": "PATCH", "url": "http://h/api/v1/users/42", "body_shape": {"json_keys": ["phone", "nick"]}},
        {"method": "POST", "url": "http://h/otp/request", "body_shape": {"json_keys": ["phone"]}},
        {"method": "GET", "url": "http://h/api/v1/users/42", "body_shape": None},
    ]}], identity="user1")
    P.seed_from_inventories([inv], path=g)
    phone = P.load(path=g)["attributes"]["phone"]
    assert [(w["method"], w["endpoint"], w["subsystem"]) for w in phone["writers"]] == [
        ("PATCH", "http://h/api/v1/users/{id}", "legacy")]
    assert [(r["purpose"], r["endpoint"]) for r in phone["readers"]] == [("otp-login", "http://h/otp/request")]


def test_same_writer_walked_by_two_identities_is_one_writer(tmp_path):
    g = str(tmp_path / "prov.json")
    page = [_form_page("http://h/settings", "http://h/settings/email", "post", [("email", "email")])]
    P.seed_from_inventories([_inv("a", page, identity="user1"), _inv("b", page, identity="user2")], path=g)
    ws = P.load(path=g)["attributes"]["email"]["writers"]
    assert len(ws) == 1 and ws[0]["identities"] == ["user1", "user2"]


def test_seed_is_idempotent_and_never_overwrites_agent_verification(tmp_path):
    g = str(tmp_path / "prov.json")
    inv = _inv("w1", [_form_page("http://h/settings", "http://h/settings/email", "post", [("email", "email")])])
    P.seed_from_inventories([inv], path=g)
    wid = P.load(path=g)["attributes"]["email"]["writers"][0]["id"]
    P.set_verification(wid, "confirm-new", "confirmation mail arrived at the new address", path=g)
    res = P.seed_from_inventories([inv], path=g)
    assert res["writers_added"] == 0
    w = P.load(path=g)["attributes"]["email"]["writers"][0]
    assert w["verification"] == "confirm-new"
    assert "confirmation mail" in w["evidence"]


def test_seed_skips_non_inventory_and_malformed(tmp_path):
    g = str(tmp_path / "prov.json")
    res = P.seed_from_inventories([{"nope": 1}, "x", None, {"walk_id": "a", "pages": "bad"}], path=g)
    assert res["writers_added"] == 0 and res["readers_added"] == 0


def test_seed_from_walk_dir_reads_only_inventories(tmp_path, monkeypatch):
    d = tmp_path / "ui-walk"
    d.mkdir()
    (d / "w1.json").write_text(json.dumps(_inv("w1", [
        _form_page("http://h/login", "http://h/login", "post", [("email", "email")])])))
    (d / "w1.replay.json").write_text(json.dumps({"entries": [{"body": "email=SECRETVALUE@x"}]}))
    (d / "canaries.json").write_text("{}")
    monkeypatch.setenv("HUNTMCP_UI_WALK_DIR", str(d))
    g = str(tmp_path / "prov.json")
    res = P.seed_from_walk_dir(path=g)
    assert res["inventories"] == 1
    assert "SECRETVALUE" not in (tmp_path / "prov.json").read_text()


# ---------------------------------------------------------------- agent edits

def test_agent_add_writer_reader_and_validation(tmp_path):
    g = str(tmp_path / "prov.json")
    wid = P.add_writer("payout", "PUT", "http://h/support/accounts/{id}/payout", "iban",
                       identity="support1", cross_account=True, path=g)
    rid = P.add_reader("payout", "POST", "http://h/billing/withdraw", "billing", path=g)
    graph = P.load(path=g)["attributes"]["payout"]
    assert graph["writers"][0]["id"] == wid and graph["writers"][0]["source"] == "agent"
    assert graph["writers"][0]["subsystem"] == "staff"
    assert graph["readers"][0]["id"] == rid
    for bad in [lambda: P.add_writer("", "PUT", "http://h/x", "f", path=g),
                lambda: P.add_writer("email", "PUT", "not a url", "f", path=g),
                lambda: P.add_reader("email", "GET", "http://h/x", "nonsense", path=g),
                lambda: P.set_verification(wid, "maybe", "", path=g),
                lambda: P.set_verification("W999", "none", "", path=g)]:
        try:
            bad()
        except ValueError:
            continue
        raise AssertionError("expected ValueError")


def test_custom_attribute_names_are_sanitised(tmp_path):
    g = str(tmp_path / "prov.json")
    P.add_writer("Billing Contact!", "POST", "http://h/a", "f", path=g)
    assert "billing-contact" in P.load(path=g)["attributes"]


def test_evidence_is_redacted(tmp_path):
    g = str(tmp_path / "prov.json")
    wid = P.add_writer("email", "POST", "http://h/settings/email", "email", path=g)
    P.set_verification(wid, "none", "Cookie: session=abcdef1234567890abcdef1234567890", path=g)  # gitleaks:allow
    assert "abcdef1234567890abcdef1234567890" not in open(g).read()  # gitleaks:allow


# ---------------------------------------------------------------- scoring

def test_writer_weakness_orders_verification_and_subsystem():
    staff_none = {"verification": "none", "subsystem": "staff", "cross_account": True}
    staff_unknown = {"verification": "unknown", "subsystem": "staff", "cross_account": True}
    self_confirm = {"verification": "confirm-new", "subsystem": "self-service", "cross_account": False}
    self_unknown = {"verification": "unknown", "subsystem": "self-service", "cross_account": False}
    assert P.writer_weakness(staff_none) > P.writer_weakness(staff_unknown) > P.writer_weakness(self_unknown)
    assert P.writer_weakness(self_unknown) > P.writer_weakness(self_confirm) > 0
    assert P.reader_trust({"purpose": "login"}) > P.reader_trust({"purpose": "other"}) > 0


def test_default_path_is_per_engagement(tmp_path, monkeypatch):
    monkeypatch.delenv("HUNTMCP_PROVENANCE_PATH", raising=False)
    p = P.default_path()
    assert p.endswith(os.path.join("thinking", "provenance.json"))
    assert "engagements" in p


def test_corrupt_file_reads_as_empty(tmp_path):
    g = tmp_path / "prov.json"
    g.write_text("{not json")
    assert P.load(path=str(g)) == {"attributes": {}, "next_id": 1}
