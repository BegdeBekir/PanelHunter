"""Lab / test stub: management panels for PanelHunter.

9080  Apache default page, phpMyAdmin 4.8.1 at /phpmyadmin/ already logged in (config auth)
9081  Dell iDRAC9 login, version from /sysmgmt/2015/bmc/info
9082  Zabbix 5.4.3 login form over HTTP at /zabbix/
9083  Webmin 1.890 (MiniServ) login over HTTP
9084  Tomcat default page, /manager/html asks for Basic auth (realm "Tomcat Manager Application")
9085  an in-house HR portal with a password form (generic login page)
9086  an intranet page that mentions vendors in passing and answers 200 to every path (soft 404) — must give nothing
7443  VMware ESXi host client over TLS (needs lab_selfsigned.pem next to the script; skipped when missing)
"""
import json
import os
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def page(title, body=""):
    return "<!DOCTYPE html><html><head><title>%s</title></head><body>%s</body></html>" % (title, body)


LOGIN = '<form method="post"><input name="user"><input type="password" name="pass"><button>Sign in</button></form>'
SITES = {
    9080: {"server": "Apache/2.4.41 (Ubuntu)", "routes": {
        "/": (200, {}, page("Apache2 Ubuntu Default Page: It works", "<h1>It works!</h1>")),
        "/phpmyadmin": (301, {"Location": "/phpmyadmin/"}, ""),
        "/phpmyadmin/": (200, {}, page("localhost / mysql | phpMyAdmin 4.8.1",
                                       '<script>PMA_commonParams.setAll({server:"1"});var PMA_VERSION="4.8.1";</script>'
                                       '<link rel="stylesheet" href="phpmyadmin.css.php?v=4.8.1">'
                                       '<div id="pma_navigation"><ul><li>information_schema</li><li>hr</li></ul></div>')),
    }},
    9081: {"server": "Apache", "routes": {
        "/": (302, {"Location": "/restgui/start.html"}, ""),
        "/restgui/start.html": (200, {}, page("iDRAC9", "<div id='app'>Integrated Dell Remote Access Controller 9</div>" + LOGIN)),
        "/sysmgmt/2015/bmc/info": (200, {"Content-Type": "application/json"},
                                   json.dumps({"Attributes": {"ADEnabled": "Disabled", "BuildVersion": "4.40.00.00", "FwVer": "4.40.00.00",
                                                              "SystemModelName": "PowerEdge R740"}})),
    }},
    9082: {"server": "nginx", "routes": {
        "/": (200, {}, page("Operations", "<a href='/zabbix/'>monitoring</a>")),
        "/zabbix/": (200, {"Set-Cookie": "zbx_session=abc; HttpOnly"},
                     page("Zabbix", '<form action="index.php" method="post"><input id="name" name="name"><input type="password" '
                                    'id="password" name="password"></form><footer>Zabbix 5.4.3. &copy; 2001&ndash;2021, '
                                    '<a href="https://www.zabbix.com/">Zabbix SIA</a></footer>')),
    }},
    9083: {"server": "MiniServ/1.890", "routes": {
        "/": (200, {}, page("Login to Webmin", '<form action="/session_login.cgi">' + LOGIN + "</form>")),
    }},
    9084: {"server": "", "routes": {
        "/": (200, {}, page("Apache Tomcat/9.0.31", "If you're seeing this, you've successfully installed Tomcat.")),
        "/manager/html": (401, {"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'}, page("401 Unauthorized")),
    }},
    9085: {"server": "Microsoft-IIS/10.0", "routes": {
        "/": (200, {}, page("Acme HR Portal - Sign in", LOGIN)),
    }},
    9086: {"server": "nginx", "soft404": page("Intranet", "<p>Our network runs on FortiGate firewalls and Cisco switches.</p>"),
           "routes": {"/": (200, {}, page("Intranet", "<p>Welcome. Our network runs on FortiGate firewalls and Cisco switches.</p>"))}},
    7443: {"server": "", "tls": True, "routes": {
        "/": (303, {"Location": "/ui/"}, ""),
        "/ui/": (200, {}, page("VMware ESXi", '<div ng-app="esxUiApp">ID_EESX_Welcome</div>')),
    }},
}


def make_handler(site):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def version_string(self):
            return site["server"]

        def do_GET(self):
            path = self.path.split("?")[0]
            if path in site["routes"]:
                status, hdrs, body = site["routes"][path]
            elif "soft404" in site:
                status, hdrs, body = 200, {}, site["soft404"]
            else:
                status, hdrs, body = 404, {}, page("404 Not Found", "<h1>Not Found</h1>")
            data = body.encode()
            self.send_response(status)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.send_header("Content-Type", hdrs.get("Content-Type", "text/html"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def send_header(self, k, v):
            if k == "Server" and not v:
                return
            super().send_header(k, v)

    return H


def serve(port, site, host="0.0.0.0"):
    srv = ThreadingHTTPServer((host, port), make_handler(site))
    if site.get("tls"):
        pem = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab_selfsigned.pem")
        if not os.path.exists(pem):
            return None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pem)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    for port, site in SITES.items():
        serve(port, site, host)
    threading.Event().wait()
