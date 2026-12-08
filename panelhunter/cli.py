"""PanelHunter — find the management and admin interfaces on the network: BMCs (iLO, iDRAC, IMM, CIMC, MegaRAC),
hypervisors (ESXi, vCenter, Proxmox, XenServer, Nutanix), network devices and firewalls (IOS XE, FortiGate, PAN-OS,
NetScaler, BIG-IP, pfSense ...), storage and backup consoles, database admin tools (phpMyAdmin, Adminer, pgAdmin,
Mongo Express), application-server managers, monitoring and remote-administration tools. Each panel is reported with
its product, version when the page gives it, the login type and whether the vendor ships default credentials, and
flagged when it is open without a login, served over clear-text HTTP, or at a version with a known critical flaw.
GET requests only; never submits a login form."""
from __future__ import annotations

import functools
import html
import http.client
import json
import os
import re
import socket
import ssl

from . import __version__
from . import _core as core
from . import _eol as eol

CONNECT_TIMEOUT = [2.0]
DEFAULT_PORTS = [80, 81, 443, 2443, 3000, 4443, 5000, 5001, 7443, 8000, 8006, 8007, 8080, 8081, 8088, 8443, 8834, 8888, 9000, 9090,
                 9443, 10000, 10443]
TLS_PORTS = {443, 2443, 4443, 5001, 7443, 8006, 8007, 8443, 8834, 9443, 10443}

# category -> severity of "management interface reachable"
CAT_SEV = {"bmc": "medium", "hypervisor": "medium", "db-admin": "medium", "app-manager": "medium", "remote-admin": "medium",
           "network": "low", "firewall": "low", "storage": "low", "backup": "low", "monitoring": "low", "itsm": "low",
           "gateway": "info", "collab": "info", "cms": "info", "generic": "info"}
CAT_LABEL = {"bmc": "Server BMC / out-of-band controller", "hypervisor": "Hypervisor / virtualisation manager",
             "db-admin": "Database administration tool", "app-manager": "Application-server manager",
             "remote-admin": "Remote administration tool", "network": "Network device management",
             "firewall": "Firewall / VPN appliance management", "storage": "Storage / NAS management", "backup": "Backup console",
             "monitoring": "Monitoring console", "itsm": "IT service management", "gateway": "Remote-access portal",
             "collab": "Collaboration application", "cms": "CMS administration", "generic": "Login page"}


class P:
    """A panel signature. ``m``: {where: regex} — any hit identifies the panel; where is t(itle), b(ody), h(eaders),
    s(erver header), r(ealm / WWW-Authenticate), c(ookies). ``ver``: {where: regex with one group}. ``anon``: body regex
    that only appears once logged in (the panel is open). ``paths``: where to look besides /. ``eol``: product name in
    the shared CVE table. ``creds``: the vendor documents default credentials. ``note``: why this interface matters."""

    def __init__(self, name, cat, m, paths=(), ver=None, anon=None, eol=None, creds=False, note="", sev=None):
        self.name, self.cat, self.m, self.paths, self.ver = name, cat, m, paths, ver or {}
        self.anon, self.eol, self.creds, self.note, self.sev = anon, eol, creds, note, sev
        self.slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


PANELS = [
    # --- BMC / out-of-band
    P("HPE iLO", "bmc", {"t": r"\biLO\b|Integrated Lights-Out", "b": r"Integrated Lights-Out|hpLogo.*iLO|/json/login_session"},
      creds=False, note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    P("Dell iDRAC", "bmc", {"t": r"iDRAC|Integrated Dell Remote Access", "b": r"Integrated Dell Remote Access Controller|/restgui/start"},
      paths=("/restgui/start.html",), creds=True,
      note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    P("Supermicro BMC", "bmc", {"b": r"ATEN International|SUPERMICRO|Supermicro BMC"}, creds=True,
      note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    P("Lenovo XClarity Controller", "bmc", {"t": r"XClarity Controller|\bXCC\b", "b": r"XClarity Controller"}, creds=True,
      note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    P("IBM IMM", "bmc", {"t": r"Integrated Management Module", "b": r"Integrated Management Module"}, creds=True,
      note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    P("Cisco IMC", "bmc", {"t": r"Cisco Integrated Management Controller", "b": r"Cisco Integrated Management Controller"}, creds=True,
      note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    P("AMI MegaRAC", "bmc", {"t": r"MegaRAC", "b": r"MegaRAC|American Megatrends"}, creds=True,
      note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    P("Fujitsu iRMC", "bmc", {"t": r"\biRMC\b", "b": r"\biRMC S\d"}, creds=True,
      note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    P("Huawei iBMC", "bmc", {"t": r"\biBMC\b"}, creds=True,
      note="a BMC gives power, console and virtual-media control of the server below the operating system"),
    # --- hypervisors
    P("VMware ESXi", "hypervisor", {"b": r"ID_EESX_Welcome|VMware ESXi|esxUiApp", "t": r"VMware ESXi"}, paths=("/ui/",),
      note="the host client controls every virtual machine on the host (console, snapshots, disks)"),
    P("VMware vCenter", "hypervisor", {"b": r"ID_VC_Welcome|vSphere Web Client|/websso/SAML2|vSphere Client", "t": r"vSphere|vCenter"},
      paths=("/ui/",), note="vCenter controls every host and VM in the cluster; it is a frequent ransomware target"),
    P("Proxmox VE", "hypervisor", {"t": r"Proxmox Virtual Environment", "b": r"pve-manager|PVE\.UIOptions"},
      ver={"b": r"pve-manager/(\d+\.\d+(?:[.-]\d+)?)|PVE[^\n]{0,40}\?ver=(\d+\.\d+-\d+)"},
      note="the Proxmox web UI controls every VM and container on the cluster"),
    P("Citrix Hypervisor / XenServer", "hypervisor", {"t": r"XenServer|Citrix Hypervisor", "b": r"Citrix Hypervisor|XenServer"}),
    P("Xen Orchestra", "hypervisor", {"t": r"Xen Orchestra"}, creds=True),
    P("oVirt / RHV Manager", "hypervisor", {"t": r"oVirt|Red Hat Virtualization", "b": r"oVirt Engine|ovirt-engine"}),
    P("Nutanix Prism", "hypervisor", {"t": r"Nutanix|Prism (?:Central|Element)", "b": r"Nutanix Web Console|PrismGateway"}, creds=True),
    P("Windows Admin Center", "remote-admin", {"t": r"Windows Admin Center", "b": r"Windows Admin Center"},
      note="Windows Admin Center manages the servers it is connected to with the signed-in user's rights"),
    # --- network devices
    P("Cisco IOS XE Web UI", "network", {"b": r"/webui/logoutconfirm|webui_wizard|Cisco IOS XE", "t": r"Cisco IOS XE"}, paths=("/webui/",),
      sev="medium", note="the IOS XE web UI was the entry point of CVE-2023-20198 / CVE-2023-20273 (mass-exploited); Cisco "
      "advises 'no ip http server' / 'no ip http secure-server' where it is not needed"),
    P("Juniper J-Web", "network", {"t": r"J-Web|Juniper Web Device Manager", "b": r"jweb|J-Web"},
      note="J-Web was the entry point of CVE-2023-36844..36847 (unauthenticated RCE chain)"),
    P("MikroTik RouterOS", "network", {"t": r"RouterOS", "b": r"RouterOS router configuration page|mikrotik\.com|/webfig/"},
      ver={"b": r"RouterOS v(\d+\.\d+(?:\.\d+)?)", "t": r"RouterOS v(\d+\.\d+(?:\.\d+)?)"}, eol="MikroTik RouterOS", creds=True),
    P("Ubiquiti UniFi", "network", {"t": r"UniFi", "b": r"UniFi Network|unifi-network"}, creds=True),
    P("Aruba", "network", {"t": r"Aruba", "b": r"ArubaOS|Aruba Networks|Aruba Instant"}, creds=True),
    P("Ruckus", "network", {"t": r"Ruckus|ZoneDirector|SmartZone", "b": r"Ruckus Wireless"}, creds=True),
    P("NETGEAR device", "network", {"t": r"NETGEAR", "r": r"NETGEAR"}, creds=True),
    P("TP-Link device", "network", {"t": r"TP-LINK|TP-Link", "r": r"TP-LINK"}, creds=True),
    P("D-Link device", "network", {"t": r"D-LINK|D-Link", "r": r"D-Link|DIR-\d|DES-\d"}, creds=True),
    P("APC Network Management Card", "network", {"t": r"APC \| Log On|Network Management Card", "b": r"NMC Login|apclogo"},
      creds=True, note="the UPS / PDU card can switch power off to every device behind it"),
    # --- firewalls / VPN / ADC
    P("Fortinet FortiGate", "firewall", {"b": r"ftnt-fortinet-grid|fgt_lang|/remote/login\?|FortiGate", "t": r"FortiGate|FortiOS"},
      paths=("/remote/login",), creds=True,
      note="FortiOS SSL-VPN and admin interfaces had several mass-exploited pre-auth flaws (CVE-2018-13379, CVE-2022-40684, "
      "CVE-2022-42475, CVE-2023-27997, CVE-2024-21762): check the firmware against Fortinet's PSIRT"),
    P("Palo Alto PAN-OS", "firewall", {"b": r"Palo Alto Networks|PAN_FORM|global-protect", "t": r"GlobalProtect|PAN-OS"},
      paths=("/global-protect/login.esp", "/php/login.php"), creds=True,
      note="PAN-OS management and GlobalProtect had pre-auth flaws (CVE-2024-3400, CVE-2024-0012 / 9474): check the version"),
    P("Citrix NetScaler", "firewall", {"b": r"NetScaler|Citrix Gateway|/vpn/resources/|ns_gui|/logon/LogonPoint", "t": r"NetScaler|Citrix Gateway"},
      paths=("/vpn/index.html", "/logon/LogonPoint/index.html"),
      note="NetScaler ADC / Gateway had mass-exploited pre-auth flaws (CVE-2019-19781, CVE-2023-3519, CVE-2023-4966 'Citrix Bleed', "
      "CVE-2025-5777): check the build"),
    P("F5 BIG-IP", "firewall", {"b": r"BIG-IP|F5 Networks|/tmui/", "t": r"BIG-IP"}, paths=("/tmui/login.jsp",), sev="medium",
      note="TMUI on a reachable interface is the vector of CVE-2020-5902 and CVE-2023-46747 (unauthenticated RCE); F5 advises "
      "exposing it on the management network only"),
    P("Ivanti Connect Secure", "firewall", {"b": r"dana-na|Pulse Connect Secure|Ivanti Connect Secure|Pulse Secure"},
      paths=("/dana-na/auth/url_default/welcome.cgi",),
      note="Pulse / Ivanti Connect Secure had mass-exploited pre-auth flaws (CVE-2019-11510, CVE-2023-46805 + CVE-2024-21887, "
      "CVE-2025-0282): run Ivanti's integrity checker"),
    P("pfSense", "firewall", {"t": r"pfSense", "b": r"pfSense|Rubicon Communications"}, creds=True),
    P("OPNsense", "firewall", {"t": r"OPNsense", "b": r"OPNsense"}, creds=True),
    P("Sophos Firewall", "firewall", {"t": r"Sophos", "b": r"Sophos (?:XG|UTM|Firewall)|webconsole/webpages"}),
    P("SonicWall", "firewall", {"t": r"SonicWall|SonicWALL", "b": r"SonicWall|SonicOS|sonicui"}, creds=True),
    P("Check Point Gaia", "firewall", {"t": r"Gaia", "b": r"Check Point Gaia|cp_gaia"}),
    P("WatchGuard Firebox", "firewall", {"t": r"WatchGuard|Fireware", "b": r"WatchGuard|Fireware XTM"}, creds=True),
    P("Zyxel", "firewall", {"t": r"ZyXEL|Zyxel"}, creds=True),
    # --- storage / backup
    P("Synology DSM", "storage", {"t": r"Synology|DiskStation", "b": r"SYNO\.SDS"}),
    P("QNAP QTS", "storage", {"t": r"QNAP|QTS", "b": r"QNAP|/cgi-bin/QTS"}, creds=True),
    P("TrueNAS", "storage", {"t": r"TrueNAS|FreeNAS", "b": r"TrueNAS|FreeNAS"}),
    P("NetApp ONTAP", "storage", {"t": r"NetApp|ONTAP|OnCommand", "b": r"NetApp|OnCommand System Manager"}),
    P("Dell EMC Unisphere", "storage", {"t": r"Unisphere", "b": r"Unisphere"}),
    P("HPE StoreServ / Primera SSMC", "storage", {"t": r"StoreServ Management Console|SSMC"}),
    P("Pure Storage FlashArray", "storage", {"t": r"Pure Storage", "b": r"Pure Storage"}),
    P("Veeam Backup Enterprise Manager", "backup", {"t": r"Veeam", "b": r"Veeam Backup"},
      note="backup consoles hold credentials for every protected system and can delete the backups"),
    P("Proxmox Backup Server", "backup", {"t": r"Proxmox Backup Server"},
      note="backup consoles hold credentials for every protected system and can delete the backups"),
    # --- database admin
    P("phpMyAdmin", "db-admin", {"t": r"phpMyAdmin", "b": r"pma_username|PMA_commonParams|phpmyadmin\.css"},
      paths=("/phpmyadmin/", "/phpMyAdmin/", "/pma/", "/dbadmin/", "/mysql/"),
      ver={"b": r"PMA_VERSION\W{1,4}(\d+\.\d+\.\d+)|phpMyAdmin (\d+\.\d+\.\d+)|[?&]v=(\d+\.\d+\.\d+)"},
      anon=r'id="pma_navigation"|class="navigation_server"', eol="phpMyAdmin",
      note="a web front-end to the database server with the rights of whoever logs in"),
    P("Adminer", "db-admin", {"t": r"Adminer", "b": r"adminer\.org|Adminer</a>"}, paths=("/adminer.php", "/adminer/"),
      ver={"b": r'class="version">(\d+\.\d+\.\d+)|Adminer (\d+\.\d+\.\d+)'}, eol="Adminer",
      note="a single-file database client: any database reachable from the web server can be logged in to from it"),
    P("pgAdmin", "db-admin", {"t": r"pgAdmin", "b": r"pgAdmin 4|pgadmin4"}, paths=("/pgadmin4/", "/pgadmin/")),
    P("phpPgAdmin", "db-admin", {"t": r"phpPgAdmin"}, paths=("/phppgadmin/",)),
    P("Mongo Express", "db-admin", {"t": r"Mongo Express", "b": r"mongo-express"}, anon=r'href="[^"]*/db/[^"]+/"|Database Name',
      note="Mongo Express often runs without its own login: every collection is then readable and writable"),
    P("Redis Commander", "db-admin", {"t": r"Redis Commander", "b": r"redis-commander"}, anon=r"redisCommander|serverTree"),
    P("SQL Server Reporting Services", "db-admin", {"t": r"SQL Server Reporting Services|Report Manager", "b": r"ReportServer"},
      paths=("/Reports/", "/ReportServer")),
    # --- application-server managers
    P("Tomcat Manager", "app-manager", {"r": r"Tomcat Manager Application", "t": r"Tomcat Web Application Manager"},
      paths=("/manager/html",), anon=r"Tomcat Web Application Manager",
      note="the manager deploys WAR files: whoever logs in runs code on the server"),
    P("Tomcat Host Manager", "app-manager", {"r": r"Tomcat Host Manager Application", "t": r"Tomcat Virtual Host Manager"},
      paths=("/host-manager/html",), anon=r"Tomcat Virtual Host Manager"),
    # --- monitoring
    P("Zabbix", "monitoring", {"t": r"Zabbix", "b": r"Zabbix SIA|zabbix\.php|zbx_sessionid"}, paths=("/zabbix/",),
      ver={"b": r"Zabbix (\d+\.\d+\.\d+)"}, eol="Zabbix", creds=True,
      note="Zabbix runs commands on every monitored host through its agents"),
    P("Nagios", "monitoring", {"r": r"Nagios", "t": r"Nagios", "b": r"Nagios (?:Core|XI)"}, paths=("/nagios/", "/nagiosxi/"),
      ver={"b": r"Nagios(?:&reg;|®)?\s*(?:Core|XI)(?:&trade;|™)?\s*(?:Version\s*)?(\d+\.\d+\.\d+)"}),
    P("Cacti", "monitoring", {"t": r"Cacti", "b": r"The Cacti Group|cactiVersion"}, paths=("/cacti/",),
      ver={"b": r"Version (\d+\.\d+\.\d+) \| \(c\)|cactiVersion\s*=\s*'(\d+\.\d+\.\d+)"}, eol="Cacti", creds=True),
    P("PRTG Network Monitor", "monitoring", {"t": r"PRTG", "b": r"PRTG Network Monitor"},
      ver={"b": r"PRTG Network Monitor\s*\(?(\d+\.\d+\.\d+(?:\.\d+)?)"}, creds=True,
      note="PRTG stores credentials for every monitored device"),
    P("Icinga Web 2", "monitoring", {"t": r"Icinga Web"}, paths=("/icingaweb2/",)),
    P("LibreNMS", "monitoring", {"t": r"LibreNMS", "b": r"LibreNMS"}),
    P("Observium", "monitoring", {"t": r"Observium"}),
    P("Checkmk", "monitoring", {"t": r"Checkmk|Check_MK", "b": r"check_mk"}, paths=("/cmk/check_mk/",)),
    P("SolarWinds Orion", "monitoring", {"t": r"SolarWinds", "b": r"SolarWinds Orion|/Orion/Login"}, paths=("/Orion/Login.aspx",),
      note="Orion stores credentials for every monitored device (SNMP, WMI, SSH)"),
    P("WhatsUp Gold", "monitoring", {"t": r"WhatsUp Gold", "b": r"WhatsUp Gold"}),
    P("Netdata", "monitoring", {"t": r"netdata dashboard", "b": r"netdata\.dashboard|netdata-dashboard"}, anon=r"netdata", sev="low",
      note="the Netdata agent has no login by default: system metrics, processes and connections are public"),
    P("Graylog", "monitoring", {"t": r"Graylog", "b": r"Graylog Web Interface"}),
    P("Splunk", "monitoring", {"t": r"Splunk", "b": r"splunkd|Splunk Enterprise"}),
    P("ManageEngine", "itsm", {"t": r"ManageEngine", "b": r"ManageEngine|ZOHO Corp"},
      note="several ManageEngine products had unauthenticated RCEs (CVE-2021-40539, CVE-2022-47966): check the build"),
    P("GLPI", "itsm", {"t": r"GLPI", "b": r"glpi_|GLPI Copyright"}, paths=("/glpi/",), creds=True),
    # --- remote administration / access
    P("Webmin", "remote-admin", {"s": r"MiniServ", "t": r"Webmin|Usermin", "b": r"/webmin/|Webmin server on"}, ver={"s": r"MiniServ/(\d+\.\d+)"},
      eol="Webmin", note="Webmin administers the whole system as root"),
    P("Cockpit", "remote-admin", {"t": r"Cockpit", "b": r"cockpit\.js|cockpit-ws"}, note="Cockpit administers the host with the user's rights"),
    P("ConnectWise ScreenConnect", "remote-admin", {"s": r"ScreenConnect", "t": r"ScreenConnect|ConnectWise Control"},
      ver={"s": r"ScreenConnect/(\d+\.\d+\.\d+)"}, eol="ConnectWise ScreenConnect",
      note="remote-support servers give hands-on access to every enrolled machine"),
    P("Kaseya VSA", "remote-admin", {"t": r"Kaseya", "b": r"Kaseya VSA"},
      note="remote-management servers run scripts on every managed machine"),
    P("Apache Guacamole", "gateway", {"t": r"Guacamole", "b": r"guac-login|guacamole-common-js"}, paths=("/guacamole/",)),
    P("RD Web Access", "gateway", {"t": r"RD Web Access|RemoteApp", "b": r"RDWeb|TSWeb"}, paths=("/RDWeb/",)),
    P("Citrix StoreFront", "gateway", {"t": r"Citrix Receiver|Citrix Workspace|StoreFront", "b": r"CitrixReceiver|StoreWeb"},
      paths=("/Citrix/StoreWeb/",)),
    P("VMware Horizon", "gateway", {"t": r"VMware Horizon", "b": r"VMware Horizon"}),
    # --- collaboration / CMS
    P("Atlassian Confluence", "collab", {"b": r"com-atlassian-confluence|confluence-base-url|Atlassian Confluence"},
      ver={"b": r'ajs-version-number" content="(\d+\.\d+\.\d+)|Atlassian Confluence (\d+\.\d+\.\d+)'}, eol="Atlassian Confluence"),
    P("Atlassian Jira", "collab", {"b": r"ajs-jira|jira\.webresources|Atlassian Jira"},
      ver={"b": r'ajs-version-number" content="(\d+\.\d+\.\d+)'}),
    P("Microsoft SharePoint", "collab", {"h": r"microsoftsharepointteamservices"},
      ver={"h": r"microsoftsharepointteamservices: (\d+\.\d+\.\d+\.\d+)"}),
    P("Roundcube Webmail", "collab", {"t": r"Roundcube", "b": r"rcmloginuser"}),
    P("WordPress admin", "cms", {"b": r"wp-submit|wp-login\.php"}, paths=("/wp-login.php",)),
    P("Joomla administrator", "cms", {"b": r"com_login|Joomla! Administrator"}, paths=("/administrator/",)),
]
PASSWORD_FIELD = r"<input[^>]+type\s*=\s*[\"']?password"
WHERE_NAMES = {"t": "title", "b": "body", "h": "headers", "s": "Server header", "r": "WWW-Authenticate", "c": "cookies"}


def is_ip(h: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in h else socket.AF_INET, h)
        return True
    except OSError:
        return False


class Site:
    def __init__(self, host, port, timeout, vhost=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.vhost = vhost or host
        self.tls = None

    def _once(self, path, tls, limit=1 << 20):
        try:
            raw = socket.create_connection((self.host, self.port), timeout=CONNECT_TIMEOUT[0])
            raw.settimeout(self.timeout)
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                raw = ctx.wrap_socket(raw, server_hostname=None if is_ip(self.vhost) else self.vhost)
            c = (http.client.HTTPSConnection if tls else http.client.HTTPConnection)(self.vhost, self.port, timeout=self.timeout)
            c.sock = raw
            c.request("GET", path, headers={"User-Agent": "Mozilla/5.0 (compatible; panelhunter/%s)" % __version__, "Accept": "*/*",
                                            "Connection": "close"})
            r = c.getresponse()
            body = r.read(limit)
            c.close()
            return Resp(path, r.status, {k.lower(): v for k, v in r.getheaders()}, body, r.msg.get_all("Set-Cookie") or [],
                        r.msg.get_all("WWW-Authenticate") or [])
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            return None

    def get(self, path, limit=1 << 20):
        if self.tls is None:
            order = [True, False] if self.port in TLS_PORTS else [False, True]
            for tls in order:
                r = self._once(path, tls, limit)
                if r is not None and not (not tls and r.status == 400 and re.search(rb"https|tls|ssl", r.raw[:2000], re.I)):
                    self.tls = tls
                    return r
            return None
        return self._once(path, self.tls, limit)

    def fetch(self, path):
        """GET with up to three redirects that stay on this host:port. Returns (final response, [locations])."""
        r, hops = self.get(path), []
        for _ in range(3):
            if not r or r.status not in (301, 302, 303, 307, 308):
                break
            loc = r.headers.get("location", "")
            m = re.match(r"(https?)://([^/:]+|\[[^\]]+\])(?::(\d+))?(/.*)?$", loc)
            if m:
                port = int(m.group(3) or (443 if m.group(1) == "https" else 80))
                if m.group(2).strip("[]") not in (self.host, self.vhost) or port != self.port:
                    hops.append(loc)
                    break
                nxt = m.group(4) or "/"
            elif loc.startswith("/"):
                nxt = loc
            elif loc:
                nxt = path.rsplit("/", 1)[0] + "/" + loc
            else:
                break
            hops.append(loc)
            n = self.get(nxt)
            if not n:
                break
            r = n
        return r, hops

    @property
    def scheme(self):
        return "https" if self.tls else "http"


class Resp:
    def __init__(self, path, status, headers, raw, cookies, auths):
        self.path, self.status, self.headers, self.raw, self.cookies, self.auths = path, status, headers, raw, cookies, auths
        self.body = raw[:400000].decode("utf-8", "replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", self.body, re.I | re.S)
        self.title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:120] if m else ""

    def field(self, where):
        if where == "t":
            return self.title
        if where == "b":
            return self.body
        if where == "h":
            return "\n".join("%s: %s" % kv for kv in self.headers.items()).lower()
        if where == "s":
            return self.headers.get("server", "")
        if where == "r":
            return "\n".join(self.auths)
        if where == "c":
            return "\n".join(self.cookies)
        return ""


def identify(resp: Resp):
    """[(P, 'where matched')] for every signature that matches the response."""
    out = []
    for p in PANELS:
        for where, rx in sorted(p.m.items(), key=lambda kv: "trshcb".index(kv[0])):  # strongest evidence first
            if re.search(rx, resp.field(where), re.I):
                out.append((p, WHERE_NAMES[where]))
                break
    # a page can name a vendor in passing; when a strong match exists (title / realm / Server), drop body-only ones
    strong = [x for x in out if x[1] != "body"]
    if not strong:
        # body-only evidence counts on a page that is itself a login (or an open panel), not on prose naming a vendor
        out = [x for x in out[:2] if login_type(resp) or (x[0].anon and re.search(x[0].anon, resp.body, re.I))]
    else:
        out = strong
    names = {x[0].name for x in out}
    if "VMware ESXi" in names:  # the ESXi host client also says "vSphere"
        out = [x for x in out if x[0].name != "VMware vCenter"]
    return out


def version_of(p: P, resp: Resp) -> str:
    for where, rx in p.ver.items():
        m = re.search(rx, resp.field(where), re.I)
        if m:
            return next((g for g in m.groups() if g), "")
    return ""


def login_type(resp: Resp) -> str:
    kinds = []
    if re.search(PASSWORD_FIELD, resp.body, re.I):
        kinds.append("form")
    for a in resp.auths:
        s = a.split()[0].lower() if a.strip() else ""
        if s and s not in kinds:
            kinds.append(s)
    return ", ".join(kinds)


def extra_version(site: Site, p: P) -> str:
    """Unauthenticated version endpoints some BMCs publish."""
    if p.name == "HPE iLO":
        r = site.get("/xmldata?item=all", limit=65536)
        if r and r.status == 200 and b"<RIMP" in r.raw:
            pn = re.search(r"<PN>[^<]*?(iLO \d)[^<]*</PN>", r.body)
            fw = re.search(r"<FWRI>([^<]+)</FWRI>", r.body)
            return " ".join(x for x in (pn.group(1) if pn else "", fw.group(1) if fw else "") if x)
    if p.name == "Dell iDRAC":
        r = site.get("/sysmgmt/2015/bmc/info", limit=65536)
        if r and r.status == 200:
            try:
                info = json.loads(r.body).get("Attributes", {})
            except ValueError:
                return ""
            return " ".join(x for x in (info.get("BuildVersion") or info.get("FwVer") or "",) if x)
    return ""


def audit(t: core.Target, args):
    try:
        socket.create_connection((t.host, t.port), timeout=CONNECT_TIMEOUT[0]).close()
    except OSError:
        return None
    site = Site(t.host, t.port, args.timeout, args.vhost)
    root, root_hops = site.fetch("/")
    if root is None:
        return None
    hostpart = "[%s]" % t.host if ":" in t.host else t.host
    base_url = "%s://%s:%d" % (site.scheme, hostpart, t.port)
    rows, F, found = [], [], {}
    where = "%s:%d" % (t.host, t.port)

    def add(check, sev, title, detail, ev, fix):
        F.append(core.Finding(t.host, t.port, check, title, sev, detail, ev, fix))

    pages = [(root, root_hops)]
    if not args.no_paths:
        baseline = site.get("/%s/" % os.urandom(6).hex(), limit=65536)
        seen_finals = {root.path}
        paths = []
        for p in PANELS:
            if not args.only or p.cat in args.only:
                paths += [x for x in p.paths if x not in paths]
        paths += [x for x in (args.extra_path or []) if x not in paths]
        for path in paths:
            r, hops = site.fetch(path)
            if not r or r.status not in (200, 401) or r.path in seen_finals:
                continue
            if baseline and r.status == baseline.status and abs(len(r.raw) - len(baseline.raw)) < 64 \
                    and r.raw[:200].replace(path.encode(), b"") == baseline.raw[:200].replace(baseline.path.encode(), b""):
                continue
            seen_finals.add(r.path)
            pages.append((r, hops))

    for resp, hops in pages:
        hits = identify(resp)
        if args.only:
            hits = [h for h in hits if h[0].cat in args.only]
        url = base_url + resp.path
        login = login_type(resp)
        if not hits and resp is root and "form" in login and not args.only:
            hits = [(P("Login page: %s" % (resp.title or "untitled"), "generic", {}), "password field")]
        for p, matched in hits:
            if p.name in found:
                continue
            ver = version_of(p, resp) or extra_version(site, p)
            anon = bool(p.anon and resp.status == 200 and re.search(p.anon, resp.body, re.I) and "form" not in login)
            found[p.name] = url
            rows.append({"host": t.host, "port": t.port, "url": url, "panel": p.name, "category": p.cat, "version": ver,
                         "login": "none (open)" if anon else (login or "?"), "status": resp.status, "title": resp.title,
                         "default_creds": p.creds, "matched_on": matched})
            ev = {"url": url, "status": resp.status, "title": resp.title, "matched_on": matched, "version": ver, "login": login}
            if p.cat != "generic":
                sev = p.sev or CAT_SEV[p.cat]
                add("panel-%s" % p.slug, sev, "%s reachable: %s" % (CAT_LABEL[p.cat], p.name),
                    "%s serves the %s interface%s (identified by its %s). %s%s" % (
                        url, p.name, " %s" % ver if ver else "", matched,
                        (p.note[0].upper() + p.note[1:] + ". ") if p.note else "",
                        "The vendor documents default credentials: test them with DefaultLogin (opt-in) if the rules of engagement "
                        "allow it." if p.creds else ""), ev,
                    "Put management interfaces on a dedicated management network / jump host and filter them from user VLANs.")
            if anon:
                add("panel-no-auth", "high", "%s open without a login" % p.name, "%s shows the logged-in %s interface to an "
                    "anonymous request." % (url, p.name), ev, "Enable authentication on %s and restrict who can reach it." % p.name)
            if site.scheme == "http" and login and not hops_to_https(hops):
                add("panel-cleartext-login", "medium" if p.cat != "generic" else "low",
                    "%s login over clear-text HTTP" % p.name, "%s asks for credentials (%s) over unencrypted HTTP: anyone on the "
                    "path can read them." % (url, login), ev, "Serve the interface over HTTPS only and redirect HTTP to it.")
            if p.eol and ver:
                a = eol.assess(p.eol, ver)
                for v in (a.vulns if a else []):
                    sev = v.severity if not v.note else {"critical": "high", "high": "medium", "medium": "low"}.get(v.severity, v.severity)
                    add("panel-%s-%s" % (p.slug, v.cve.lower()), sev, "%s %s: %s (%s)" % (p.name, ver, v.title, v.cve),
                        "%s reports %s %s.%s" % (url, p.name, ver, " Condition (not verified remotely, severity lowered one level): "
                                                 + v.note + "." if v.note else ""), {"cve": v.cve, **ev}, "Update %s." % p.name)
                if a and a.status == "end-of-life":
                    add("panel-%s-eol" % p.slug, "medium", "End-of-life %s %s" % (p.name, ver), a.reason + ".", ev,
                        "Move to a supported %s release." % p.name)
    # one clear-text login finding per port: the most severe
    clear = [f for f in F if f.check == "panel-cleartext-login"]
    if len(clear) > 1:
        keep = max(clear, key=lambda f: core.SEVERITIES.index(f.severity))
        F = [f for f in F if f.check != "panel-cleartext-login" or f is keep]
    return (rows, F) if rows else None


def hops_to_https(hops) -> bool:
    return any(h.lower().startswith("https://") for h in hops)


async def run(args) -> int:
    CONNECT_TIMEOUT[0] = args.connect_timeout
    targets = core.build_targets(args, services=("http", "https", "http-alt", "https-alt", "http-proxy", "www", "ssl/http"),
                                 ports=tuple(DEFAULT_PORTS))
    targets = core.with_ports(targets, args.ports or DEFAULT_PORTS)
    report = core.Report("panelhunter", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "ports")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("url", "URL"), ("panel", "PANEL"), ("category", "CATEGORY"), ("version", "VERSION"), ("login", "LOGIN")]
CATEGORIES = sorted(set(CAT_SEV) - {"generic"})


def parser():
    p = core.base_parser("panelhunter", "Find management and admin web interfaces (BMC, hypervisor, network / firewall, storage, "
                         "database admin, app-server manager, monitoring, remote admin) with product, version, login type, "
                         "open / clear-text logins and known critical versions.", __version__,
                         epilog="examples:\n  panelhunter 10.0.0.0/24\n  panelhunter --from web.json -o panels.json\n"
                                "  panelhunter --from scan.json --only bmc,hypervisor")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports for targets without one (default: %d web / admin ports)" % len(DEFAULT_PORTS))
    g.add_argument("--only", type=lambda s: [x.strip() for x in s.split(",") if x.strip()],
                   help="only these categories: " + ", ".join(CATEGORIES))
    g.add_argument("--no-paths", action="store_true", help="look at / only (no well-known panel paths such as /phpmyadmin/)")
    g.add_argument("--extra-path", action="append", metavar="PATH", help="another path to look at (repeatable)")
    g.add_argument("--vhost", help="Host header / SNI to send (default: the target as given)")
    g.add_argument("--connect-timeout", type=float, default=2.0, help="TCP connect timeout (default 2)")
    p.set_defaults(timeout=6.0, concurrency=48)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
