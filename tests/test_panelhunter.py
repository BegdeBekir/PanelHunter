import argparse
import copy
import json

import fake_panels as fp
import pytest

from panelhunter import _core as core
from panelhunter import cli


def args(**kw):
    a = argparse.Namespace(timeout=3.0, connect_timeout=2.0, vhost=None, no_paths=False, extra_path=None, only=None)
    a.__dict__.update(kw)
    return a


def run(site, **kw):
    srv = fp.serve(0, site, "127.0.0.1")
    try:
        return cli.audit(core.Target("127.0.0.1", srv.server_address[1]), args(**kw))
    finally:
        srv.shutdown()
        srv.server_close()


def checks(res):
    return {f.check: f for f in res[1]} if res else {}


def test_phpmyadmin_open_and_vulnerable():
    res = run(fp.SITES[9080])
    rows = {r["panel"]: r for r in res[0]}
    pma = rows["phpMyAdmin"]
    assert pma["url"].endswith("/phpmyadmin/") and pma["version"] == "4.8.1" and pma["login"] == "none (open)"
    c = checks(res)
    assert c["panel-no-auth"].severity == "high"
    assert c["panel-phpmyadmin"].severity == "medium"
    assert c["panel-phpmyadmin-cve-2018-12613"].severity == "medium"  # needs a login: lowered one level
    assert "panel-cleartext-login" not in c  # nothing asks for a password


def test_idrac_version_from_bmc_info():
    res = run(fp.SITES[9081])
    row = res[0][0]
    assert row["panel"] == "Dell iDRAC" and row["version"] == "4.40.00.00" and row["login"] == "form" and row["default_creds"]
    c = checks(res)
    assert c["panel-dell-idrac"].severity == "medium" and "DefaultLogin" in c["panel-dell-idrac"].detail
    assert c["panel-cleartext-login"].severity == "medium"


def test_zabbix_cve_with_condition_is_lowered():
    c = checks(run(fp.SITES[9082]))
    assert c["panel-zabbix-cve-2022-23131"].severity == "high"
    assert "SAML" in c["panel-zabbix-cve-2022-23131"].detail
    assert c["panel-zabbix"].severity == "low"


def test_webmin_from_server_header():
    res = run(fp.SITES[9083])
    assert res[0][0]["version"] == "1.890" and res[0][0]["matched_on"] == "title"
    assert checks(res)["panel-webmin-cve-2019-15107"].severity == "critical"


def test_tomcat_manager_realm():
    res = run(fp.SITES[9084])
    rows = {r["panel"]: r for r in res[0]}
    assert rows["Tomcat Manager"]["login"] == "basic" and rows["Tomcat Manager"]["matched_on"] == "WWW-Authenticate"
    assert "Tomcat Host Manager" not in rows  # 404 there


def test_generic_login_page():
    res = run(fp.SITES[9085])
    assert res[0][0]["panel"] == "Login page: Acme HR Portal - Sign in" and res[0][0]["category"] == "generic"
    c = checks(res)
    assert set(c) == {"panel-cleartext-login"} and c["panel-cleartext-login"].severity == "low"


def test_prose_and_soft_404_give_nothing():
    assert run(fp.SITES[9086]) is None


def test_no_paths_only_root():
    assert run(fp.SITES[9080], no_paths=True) is None  # the default Apache page is not a panel


def test_only_filter():
    assert run(fp.SITES[9080], only=["bmc"]) is None
    assert run(fp.SITES[9081], only=["bmc"])[0][0]["panel"] == "Dell iDRAC"


def test_extra_path():
    site = copy.deepcopy(fp.SITES[9085])
    site["routes"]["/ops/"] = (200, {}, fp.page("Cacti", "<div class='versionInfo'>Version 1.2.22 | (c) 2004-2023 - The Cacti Group</div>"
                                                + fp.LOGIN))
    res = run(site, extra_path=["/ops/"])
    rows = {r["panel"]: r for r in res[0]}
    assert rows["Cacti"]["version"] == "1.2.22"
    assert checks(res)["panel-cacti-cve-2022-46169"].severity == "high"


def test_open_redirect_to_https_is_not_cleartext():
    site = {"server": "", "routes": {"/": (200, {}, fp.page("Login to Webmin", fp.LOGIN))}}
    resp = cli.Resp("/", 200, {}, fp.page("x", fp.LOGIN).encode(), [], [])
    assert cli.login_type(resp) == "form"
    assert cli.hops_to_https(["https://10.0.0.5:10000/"]) and not cli.hops_to_https(["/login"])
    assert run(site)[0][0]["panel"] == "Webmin"


@pytest.mark.parametrize("title,body,expected", [
    ("VMware ESXi", '<div ng-app="esxUiApp">ID_EESX_Welcome</div>', "VMware ESXi"),
    ("vSphere Client", "ID_VC_Welcome", "VMware vCenter"),
    ("Proxmox Virtual Environment", "", "Proxmox VE"),
    ("Login", '<script src="/js/fgt_lang.js"></script>' + fp.LOGIN, "Fortinet FortiGate"),
    ("", "/dana-na/auth/url_default/welcome.cgi Ivanti Connect Secure" + fp.LOGIN, "Ivanti Connect Secure"),
    ("BIG-IP&reg;- Redirect", "", "F5 BIG-IP"),
    ("Adminer", '<span class="version">4.7.8</span>' + fp.LOGIN, "Adminer"),
    ("Mongo Express", "", "Mongo Express"),
])
def test_signatures(title, body, expected):
    names = [p.name for p, _ in cli.identify(cli.Resp("/", 200, {}, fp.page(title, body).encode(), [], []))]
    assert names and names[0] == expected


def test_esxi_does_not_also_match_vcenter():
    names = [p.name for p, _ in cli.identify(cli.Resp("/", 200, {}, fp.page("VMware ESXi", "vSphere ID_EESX_Welcome").encode(), [], []))]
    assert names == ["VMware ESXi"]


def test_ilo_xmldata():
    xml = ("<RIMP><HSI><SPN>ProLiant DL380 Gen9</SPN></HSI><MP><ST>OK</ST><PN>Integrated Lights-Out 4 (iLO 4)</PN>"
           "<FWRI>2.55</FWRI></MP></RIMP>")
    site = {"server": "", "routes": {"/": (200, {}, fp.page("iLO 4", fp.LOGIN)), "/xmldata": (200, {}, xml)}}
    res = run(site)
    assert res[0][0]["panel"] == "HPE iLO" and res[0][0]["version"] == "iLO 4 2.55"


def test_from_webinventory_rows(tmp_path):
    p = tmp_path / "web.json"
    p.write_text(json.dumps({"results": [{"host": "10.0.0.5", "port": 9443, "url": "https://10.0.0.5:9443/"},
                                         {"host": "10.0.0.6", "port": 22, "service": "ssh"}]}))
    t = core.targets_from_results(str(p), services=("http", "https"), ports=(80,))
    assert [(x.host, x.port) for x in t] == [("10.0.0.5", 9443)]


def test_parser_defaults():
    a = cli.parser().parse_args(["10.0.0.1", "--only", "bmc,db-admin"])
    assert a.only == ["bmc", "db-admin"] and a.timeout == 6.0
