#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dialer Health Check - a read-only health check for VICIdial / ViciBox servers.

    python3 dialer_check.py            full report
    python3 dialer_check.py --share    same report with IP addresses and names hidden, to post in a forum
    python3 dialer_check.py --json     for scripts

It changes nothing: it reads files, runs status commands and sends the database only SELECT and SHOW.
It sends nothing anywhere: no telemetry, no account, no internet needed.
Run it as root on the dialer, because the dialer's background programs and schedule belong to root.

Made by Global Connection Solutions. MIT licence. Not affiliated with the VICIdial Group.
"""
import datetime
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time

VERSION = "1.0.2"
HOME = "https://www.globalconnectionsolution.com/opsagent/"
CONF = os.environ.get("ASTGUICLIENT_CONF", "/etc/astguiclient.conf")
CRIT, WARN, OK, SKIP = "PROBLEM", "WARNING", "OK", "SKIPPED"
RESULTS = []
NAMES = set()                                   # names to hide with --share


# ------------------------------------------------------------------ helpers: the only places that touch the system

class Skip(Exception):
    pass


def run(cmd, timeout=20, env=None):
    """Run one status command. -> (exit code, output)"""
    try:
        e = dict(os.environ, LC_ALL="C")
        e.update(env or {})
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=e)
        try:
            out = p.communicate(timeout=timeout)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            return 124, "%s did not answer in %d seconds" % (cmd[0], timeout)
        return p.returncode, out.decode("utf-8", "replace").strip()
    except OSError:
        return 127, "%s is not installed" % cmd[0]


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def conf():
    out = {}
    for line in read(CONF).splitlines():
        if "=>" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=>", 1)
            out[k.strip()] = v.strip()
    return out


def sql(query):
    """Read from the dialer's database. Anything that is not a SELECT or SHOW is refused here."""
    if not re.match(r"(SELECT|SHOW)\s", query) or ";" in query:
        raise RuntimeError("only SELECT and SHOW are allowed")
    c = conf()
    client = shutil.which("mysql") or shutil.which("mariadb")
    if not client:
        raise Skip("the mysql command is not installed here")
    rc, out = run([client, "--batch", "--skip-column-names", "--connect-timeout=5", "-h", c.get("VARDB_server", "localhost"),
                   "-P", c.get("VARDB_port", "3306"), "-u", c.get("VARDB_user", "cron"), c.get("VARDB_database", "asterisk"), "-e", query],
                  env={"MYSQL_PWD": c.get("VARDB_pass", "1234")})
    if rc != 0:
        raise Skip("the database did not answer: " + out[:140])
    return [ln.split("\t") for ln in out.splitlines() if ln]


def ast(command):
    rc, out = run(["asterisk", "-rx", command])
    if rc != 0:
        raise Skip("Asterisk did not answer" if rc != 127 else "Asterisk is not installed on this server")
    return out


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def keepalives():
    """The digits in VARactive_keepalives say which jobs this server does in a cluster."""
    return conf().get("VARactive_keepalives", "")


def add(state, title, why="", do=""):
    RESULTS.append({"state": state, "title": title, "why": why, "do": do})


CHECKS = []


def check(label):
    def wrap(fn):
        CHECKS.append((label, fn))
        return fn
    return wrap


# ------------------------------------------------------------------ the server

@check("Disk space")
def disk():
    seen, bad = set(), False
    for path in ("/", "/var", "/var/spool/asterisk", "/var/lib/mysql"):
        if not os.path.exists(path) or os.stat(path).st_dev in seen:
            continue
        seen.add(os.stat(path).st_dev)
        u = shutil.disk_usage(path)
        pct = 100.0 * u.used / u.total
        if pct >= 85:
            bad = True
            add(CRIT if pct >= 95 else WARN, "Disk %s is %d%% full (%.1f GB free)" % (path, pct, u.free / 1e9),
                "When the disk fills up, calls stop being recorded and database tables can break.",
                "See what is big: du -xsh /var/spool/asterisk/* /var/log/* 2>/dev/null | sort -h | tail. Move old recordings to other storage.")
    if not bad:
        add(OK, "Disk space is fine")


@check("Memory and load")
def memory():
    m = dict(re.findall(r"^(\w+):\s+(\d+)", read("/proc/meminfo"), re.M))
    if "MemAvailable" not in m:
        raise Skip("cannot read the memory figures")
    free = 100.0 * int(m["MemAvailable"]) / int(m["MemTotal"])
    load, cpus = num((read("/proc/loadavg") or "0").split()[0]), os.cpu_count() or 1
    if free < 5:
        add(CRIT, "Memory is almost full (%d%% free)" % free, "The server may stop programs by itself, often the database.",
            "See the biggest users: ps -eo rss,comm --sort=-rss | head")
    if load > cpus * 2:
        add(WARN, "The server is overloaded (load %.1f on %d CPUs)" % (load, cpus), "Audio gets choppy and agent screens lag.",
            "Lower the dial level or move agents to another server. Check for slow queries with: mysql -e 'SHOW FULL PROCESSLIST'")
    if free >= 5 and load <= cpus * 2:
        add(OK, "Memory and load are fine")


@check("Services")
def services():
    rc, listing = run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"])
    if rc != 0:
        raise Skip("systemctl is not available")
    enabled = set(ln.split()[0].replace(".service", "") for ln in listing.splitlines() if re.search(r"\senabled\b", ln))
    bad = False
    for units, label in ((("mariadb", "mysql", "mysqld"), "The database"), (("apache2", "httpd", "nginx"), "The web server")):
        unit = next((u for u in units if u in enabled), None)
        if unit and run(["systemctl", "is-active", unit])[1].split("\n")[0] not in ("active", "activating", "reloading"):
            bad = True
            add(CRIT, "%s is not running (%s)" % (label, unit), "Agents cannot log in or work until it runs.",
                "Read why it stopped: journalctl -u %s -n 50. Then: systemctl start %s" % (unit, unit))
    if set("123456") & set(keepalives()) and run(["asterisk", "-rx", "core show uptime"])[0] != 0:
        bad = True
        add(CRIT, "Asterisk is not answering", "No calls can be made or received on this server.",
            "Check the disk first, then the end of /var/log/asterisk/messages.")
    try:
        sql("SELECT 1")
    except Skip as e:
        if "did not answer" in str(e):
            bad = True
            add(CRIT, "The database does not answer this server", "VICIdial cannot work without it: agents cannot log in and no calls are dialled.",
                "Check the disk first, then the database service. In a cluster also check the network to %s. It said: %s"
                % (conf().get("VARDB_server", "localhost"), str(e).split(": ", 1)[-1]))
    if not bad:
        add(OK, "Database, web server and Asterisk are running")


# ------------------------------------------------------------------ VICIdial's own programs

SCREENS = (("1", "ASTupdate"), ("2", "ASTsend"), ("2", "ASTlisten"), ("3", "ASTVDauto"), ("4", "ASTVDremote"), ("5", "ASTVDadapt"), ("6", "ASTfastlog"))


@check("VICIdial background programs")
def programs():
    if os.geteuid() != 0:
        raise Skip("run as root to see them")
    want = [s for digit, s in SCREENS if digit in keepalives()]
    if not want:
        raise Skip("this server is not set to run dialer programs (VARactive_keepalives)")
    rc, out = run(["screen", "-ls"])
    if rc == 127:
        raise Skip(out)
    gone = [s for s in want if s not in out]
    if gone:
        add(CRIT, "VICIdial programs have stopped: " + ", ".join(gone),
            "Without them the dialer stops placing calls, agents get stuck and reports stop updating.",
            "VICIdial restarts them every minute from root's crontab. If they stay away, run /usr/share/astguiclient/ADMIN_keepalive_ALL.pl --debug and read the error.")
    else:
        add(OK, "All %d VICIdial background programs are running" % len(want))


@check("VICIdial schedule")
def schedule():
    if os.geteuid() != 0:
        raise Skip("run as root to see root's crontab")
    digits = keepalives()
    if not set("123456") & set(digits):
        raise Skip("this server is not set to run dialer programs")
    rc, out = run(["crontab", "-l"])
    if rc == 127:
        raise Skip(out)
    live = "\n".join(ln for ln in out.splitlines() if not ln.lstrip().startswith("#"))
    gone = []
    if "ADMIN_keepalive_ALL" not in live:
        gone.append("the keepalive (restarts programs, writes phone and carrier files)")
    if "5" in digits and "AST_VDhopper" not in live:      # 5 = the one server in a cluster that does the campaign work
        gone.append("the hopper (loads leads to dial)")
    if gone:
        add(CRIT, "VICIdial's schedule is missing " + " and ".join(gone), "The dialer slowly stops working, with no error on screen.",
            "Compare 'crontab -l' as root with a backup or another working dialer of the same version, and put the missing lines back.")
    else:
        add(OK, "VICIdial's schedule is in place")


@check("Server clocks")
def clocks():
    bad = False
    before = time.time()
    rows = sql("SELECT UNIX_TIMESTAMP(NOW())")
    diff = abs(num(rows[0][0]) - (before + time.time()) / 2)
    if diff > 5:
        bad = True
        add(CRIT, "The database clock and this server's clock differ by %d seconds" % diff,
            "This causes the 'time synchronization' message on agent screens.", "Make every server use the same time source, then restart the time service (chronyd or ntpd).")
    # every dialer writes its clock here each second; an old value is what the agent screen complains about
    for ip, age in sql("SELECT u.server_ip, UNIX_TIMESTAMP(NOW())-UNIX_TIMESTAMP(u.last_update) FROM server_updater u "
                       "JOIN servers s ON s.server_ip=u.server_ip WHERE s.active='Y' AND s.active_asterisk_server='Y'"):
        if abs(num(age)) > 30:
            bad = True
            add(CRIT, "Dialer %s last reported %s ago" % (ip, span(abs(num(age)))),
                "Agents on it see 'There is a time synchronization problem with your system'.",
                "On that server check that the ASTupdate program runs (screen -ls) and that its clock is right (date).")
    if not bad:
        add(OK, "Clocks agree and every dialer is reporting in")


def span(sec):
    return "%d seconds" % sec if sec < 120 else "%d minutes" % (sec // 60) if sec < 7200 else "%d hours" % (sec // 3600) if sec < 172800 else "%d days" % (sec // 86400)


@check("Phone and carrier changes")
def rebuild():
    ip = conf().get("VARserver_ip", "")
    if not re.match(r"[0-9.]+$", ip):
        raise Skip("no server address in " + CONF)
    q = "SELECT rebuild_conf_files, generate_vicidial_conf, active_asterisk_server FROM servers WHERE server_ip='%s'" % ip
    rows = sql(q)
    if not rows or rows[0][2] != "Y":
        raise Skip("this server does not take calls")
    if rows[0][1] == "N":
        add(WARN, "New phones and carriers are not written to Asterisk on this server", "'Generate conf files' is set to N, so changes in the admin pages have no effect.",
            "Admin > Servers > this server > Generate conf files: Y. Leave it if you edit the Asterisk files by hand.")
        return
    waited = 0
    while rows and rows[0][0] == "Y" and waited < 130:    # normally done by the keepalive within a minute
        if not waited:
            progress("a phone or carrier change is waiting, watching it for up to 2 minutes...")
        time.sleep(10)
        waited += 10
        rows = sql(q)
    if rows and rows[0][0] == "Y":
        add(CRIT, "Phone and carrier changes are stuck and not reaching Asterisk", "New phones cannot register and carrier changes do nothing.",
            "Run /usr/share/astguiclient/ADMIN_keepalive_ALL.pl --debug as root and read where it stops.")
    else:
        add(OK, "Phone and carrier changes reach Asterisk")


# ------------------------------------------------------------------ calls

@check("Carriers")
def carriers():
    bad = False
    for ln in ast("sip show peers").splitlines():
        m = re.match(r"^(\S+?)(?:/\S*)?\s+(\d+\.\d+\.\d+\.\d+)\s.*\b(UNREACHABLE|LAGGED)\b", ln)
        if m and not m.group(1).isdigit():                # numeric names are agent phones
            bad = True
            NAMES.add(m.group(1))
            down = m.group(3) == "UNREACHABLE"
            add(CRIT if down else WARN, "Carrier '%s' (%s) %s" % (m.group(1), m.group(2), "does not answer" if down else "answers slowly"),
                "Calls sent to it fail." if down else "Calls through it connect late.",
                "If its calls still work, the carrier just ignores the check: set qualify=no. Otherwise ask the carrier if this server's IP address is allowed.")
    try:
        reg = ast("sip show registry")
    except Skip:
        reg = ""
    for ln in reg.splitlines():
        m = re.search(r"\b(Rejected|Timeout|No Authentication|Failed)\b", ln)
        if m:
            bad = True
            add(CRIT, "Login to carrier %s is failing (%s)" % (ln.split()[0], m.group(1)), "Inbound calls from it will not arrive.",
                "Rejected or No Authentication: check the username and password. Timeout: check the address and the firewall.")
    add(OK, "Carriers answer") if not bad else None


@check("Webphones")
def webphones():
    try:
        n = int(num(sql("SELECT COUNT(*) FROM phones WHERE is_webphone IN ('Y','Y_API_LAUNCH') AND active='Y'")[0][0]))
    except Skip as e:
        raise Skip("this VICIdial version has no webphone setting" if "Unknown column" in str(e) else str(e))
    if not n:
        raise Skip("no webphones are set up")
    m = re.search(r"HTTPS Server Enabled and Bound to \S*?:(\d+)", ast("http show status"))
    if not m:
        add(CRIT, "Webphones are set up (%d), but Asterisk's secure web port is off" % n, "Webphones cannot register. Agents see 'No one is in your session'.",
            "In /etc/asterisk/http.conf set tlsenable=yes, tlsbindaddr=0.0.0.0:8089 and the certificate files, then restart Asterisk when no calls are running.")
        return
    try:
        pem = ssl.get_server_certificate(("127.0.0.1", int(m.group(1))))
    except Exception:
        add(WARN, "Asterisk's secure web port %s did not show a certificate" % m.group(1), "Browsers will refuse to connect webphones to it.",
            "Check tlscertfile and tlsprivatekey in /etc/asterisk/http.conf, and that Asterisk may read both files.")
        return
    days = cert_days(pem)
    if days is None:
        raise Skip("could not read the certificate date (openssl missing)")
    if days < 14:
        add(CRIT if days < 3 else WARN, "The webphone certificate %s" % ("has expired" if days < 0 else "expires in %d days" % days),
            "When it expires every webphone stops registering at once.",
            "Renew it. Asterisk keeps using the old one until its web server is reloaded: asterisk -rx 'module reload http'")
    else:
        add(OK, "Webphone port is open and its certificate is good for %d more days" % days)


def cert_days(pem):
    try:
        p = subprocess.Popen(["openssl", "x509", "-noout", "-enddate"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out = p.communicate(pem.encode())[0].decode()
        end = datetime.datetime.strptime(out.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y GMT")
        return (end - datetime.datetime(1970, 1, 1)).total_seconds() / 86400.0 - time.time() / 86400.0
    except (OSError, IndexError, ValueError):
        return None


DIALS = "c.active='Y' AND c.dial_method NOT IN ('MANUAL','INBOUND_MAN')"


@check("Leads to dial")
def hopper():
    bad = False
    for camp, hop, agents, level, lists in sql(
            "SELECT c.campaign_id, (SELECT COUNT(*) FROM vicidial_hopper h WHERE h.campaign_id=c.campaign_id), "
            "(SELECT COUNT(*) FROM vicidial_live_agents a WHERE a.campaign_id=c.campaign_id), c.auto_dial_level, "
            "(SELECT COUNT(*) FROM vicidial_lists l WHERE l.campaign_id=c.campaign_id AND l.active='Y') FROM vicidial_campaigns c WHERE " + DIALS):
        NAMES.add(camp)
        if num(agents) > 0 and num(hop) == 0 and num(level) > 0 and num(lists) > 0:
            bad = True
            add(CRIT, "Campaign %s has no leads to dial, and agents are waiting (%d logged in)" % (camp, num(agents)), "Agents sit and wait.",
                "Open the campaign's 'hopper' link. Then check: list reset, dial statuses, lead filter, and the calling hours for the leads' time zones.")
    add(OK, "Campaigns with agents have leads to dial") if not bad else None


@check("Dropped calls")
def drops():
    bad = False
    for camp, pct, calls in sql("SELECT s.campaign_id, s.drops_answers_today_pct, s.calls_today FROM vicidial_campaign_stats s "
                                "JOIN vicidial_campaigns c ON c.campaign_id=s.campaign_id WHERE c.active='Y' AND s.calls_today > 200"):
        NAMES.add(camp)
        if num(pct) > 3:
            bad = True
            add(WARN, "Campaign %s: %.1f%% of answered calls were dropped today" % (camp, num(pct)), "People answered and no agent was free. The usual US limit is 3%.",
                "Lower the dial level, or use the ADAPT_TAPERED dial method with a drop limit of 3.")
    add(OK, "Dropped calls are within 3%") if not bad else None


@check("Do-not-call and calling hours")
def rules():
    bad = False
    if sql("SELECT phone_number FROM vicidial_dnc LIMIT 1"):
        for (camp,) in sql("SELECT c.campaign_id FROM vicidial_campaigns c WHERE %s AND c.use_internal_dnc='N' AND c.use_campaign_dnc='N'" % DIALS):
            bad = True
            NAMES.add(camp)
            add(WARN, "Campaign %s does not use your do-not-call list" % camp, "It can call people who asked not to be called.",
                "Campaign > Detail view > Use Internal DNC List: Y")
    for camp, name, start, stop in sql("SELECT c.campaign_id, t.call_time_id, t.ct_default_start, t.ct_default_stop FROM vicidial_campaigns c "
                                       "JOIN vicidial_call_times t ON t.call_time_id=c.local_call_time WHERE " + DIALS):
        a, b = int(num(start)), int(num(stop))
        if a < 800 or b > 2100:
            bad = True
            NAMES.add(camp)
            add(WARN, "Campaign %s may call from %d:%02d to %d:%02d, the called person's time" % (camp, a // 100, a % 100, b // 100, b % 100),
                "US sales calls are normally allowed from 8 am to 9 pm local time. Its call time is '%s'." % name, "Campaign > Local Call Time: 9am-9pm")
    add(OK, "Do-not-call and calling hours look right") if not bad else None


# ------------------------------------------------------------------ the database

@check("Database connections")
def connections():
    used, cap = num(sql("SHOW GLOBAL STATUS LIKE 'Threads_connected'")[0][1]), num(sql("SHOW GLOBAL VARIABLES LIKE 'max_connections'")[0][1])
    if cap and used >= cap * 0.85:
        add(CRIT if used >= cap * 0.95 else WARN, "The database is nearly out of connections (%d of %d)" % (used, cap), "Agent screens freeze and logins fail.",
            "Look for stuck queries with SHOW FULL PROCESSLIST. Raise max_connections in my.cnf at a quiet time.")
    else:
        add(OK, "Database connections are fine (%d of %d)" % (used, cap))


@check("Database tables")
def tables():
    rows = sql("SELECT table_name, IFNULL(engine,''), IFNULL(table_rows,0), IFNULL(table_comment,'') FROM information_schema.tables "
               "WHERE table_schema=DATABASE() AND table_type='BASE TABLE'")
    broken = [r[0] for r in rows if not r[1] or re.search(r"crashed|corrupt|incorrect key file", r[-1], re.I)]
    big = sorted(((num(r[2]), r[0]) for r in rows if len(r) > 3 and re.match(r"(call_log|vicidial_\w*log\w*)$", r[0]) and not r[0].endswith("_archive")), reverse=True)
    if broken:
        add(CRIT, "Damaged database tables: " + ", ".join(broken[:6]), "The dialer freezes or loses call records. It often follows a full disk or a sudden restart.",
            "Make a backup, then repair at a quiet time: mysqlcheck --repair <database> <table>")
    if big and big[0][0] >= 8000000:
        add(WARN, "The log tables are very large (%s has %s rows)" % (big[0][1], "{:,}".format(int(big[0][0]))), "Real-time screens and reports get slow and can freeze at busy hours.",
            "VICIdial has its own archive script. Outside working hours, after a backup: /usr/share/astguiclient/ADMIN_archive_log_tables.pl --months=6")
    if not broken and not (big and big[0][0] >= 8000000):
        add(OK, "Database tables look healthy")


@check("Default passwords")
def passwords():
    bad = False
    if sql("SELECT user FROM vicidial_users WHERE user='6666' AND pass='1234' AND active='Y'"):
        bad = True
        add(CRIT, "The admin user 6666 still has VICIdial's default password", "Anyone who can open the admin page can take over the dialer.",
            "Admin > Users > 6666: set a long password, or make your own admin user and switch 6666 off.")
    if conf().get("VARDB_pass") == "1234":
        rc, out = run(["ss", "-ltn"])
        if rc == 0 and re.search(r"(0\.0\.0\.0|\*|\[::\]):3306\b", out):
            bad = True
            add(WARN, "The database uses VICIdial's default password and listens on every network address", "If the firewall lets port 3306 through, anyone can read your leads.",
                "Test it from a computer outside your network: nc -z -w 5 <server address> 3306 && echo OPEN || echo CLOSED. "
                "CLOSED is fine. If it says OPEN, let only your own dialer servers reach port 3306 in the firewall.")
    add(OK, "No default passwords found") if not bad else None


# ------------------------------------------------------------------ report

QUIET = False


def progress(text):
    if not QUIET:
        sys.stderr.write("  ... %s\n" % text)


def hide(text):
    for n in sorted(NAMES, key=len, reverse=True):
        text = re.sub(r"(?<![\w-])%s(?![\w-])" % re.escape(n), "xxxx", text)
    text = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", lambda m: m.group(0) if m.group(0) in ("0.0.0.0", "127.0.0.1") else "x.x.x.x", text)
    return re.sub(r"(Login to carrier )\S+", r"\1xxxx", text)


def main(argv):
    global QUIET
    unknown = [a for a in argv if a not in ("--share", "--json", "--no-color")]
    if unknown:
        print(__doc__.strip() if unknown[0] in ("-h", "--help") else VERSION if unknown[0] == "--version" else "Unknown option %s. Try --help" % unknown[0])
        return 0 if unknown[0] in ("-h", "--help", "--version") else 3
    share, QUIET = "--share" in argv, "--json" in argv
    if not conf():
        print("This does not look like a VICIdial server (%s is missing or not readable). Run it on the dialer, as root." % CONF)
        return 3
    for label, fn in CHECKS:
        try:
            fn()
        except Skip as e:
            add(SKIP, label, str(e))
        except Exception as e:                            # one failed check must never stop the others
            add(SKIP, label, "could not be checked (%s)" % str(e)[:120])
    res = [dict((k, hide(v) if share else v) for k, v in r.items()) for r in RESULTS]
    crit, warn = [r for r in res if r["state"] == CRIT], [r for r in res if r["state"] == WARN]
    code = 2 if crit else 1 if warn else 0
    if QUIET:
        print(json.dumps({"version": VERSION, "problems": len(crit), "warnings": len(warn), "results": res}, indent=1))
        return code
    colour = sys.stdout.isatty() and "--no-color" not in argv
    paint = lambda c, t: "\033[%sm%s\033[0m" % (c, t) if colour else t
    print("\n" + paint("1", "Dialer Health Check %s" % VERSION) + "   " + time.strftime("%Y-%m-%d %H:%M"))
    print("Read-only. Nothing was changed or sent.\n")
    for r in crit + warn:
        print(paint("1;31" if r["state"] == CRIT else "1;33", "[%s] " % r["state"]) + paint("1", r["title"]))
        print("   Why it matters: " + r["why"])
        print("   What to do:     " + r["do"] + "\n")
    for r in res:
        if r["state"] == OK:
            print(paint("32", "[OK] ") + r["title"])
    for r in res:
        if r["state"] == SKIP:
            print(paint("2", "[skipped] %s: %s" % (r["title"], r["why"])))
    done = len([r for r in res if r["state"] == OK])
    print("\n" + paint("1", "%d problem%s, %d warning%s, %d fine" % (len(crit), "" if len(crit) == 1 else "s", len(warn), "" if len(warn) == 1 else "s", done)))
    if (crit or warn) and not share:
        print("To ask for help in a forum, run it again with --share: addresses and names are hidden.")
    print("OpsAgent watches for these all day and prepares the fix for your approval: " + HOME + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
