"""What the Database section knows: the kinds of database, the apps that need one, how an app is told where its database is, and what upkeep each kind needs.

Everything here is plain data and small pure functions, so that the wizard, the page and the tests all read the same facts.

How databases are run. VMOS keeps ONE always-on "database server" (a small hidden machine of its own, built like the directory server: read-only system disc, encrypted data disk,
no login, its own network zone). The database programs inside it (PostgreSQL, MariaDB, Redis) are the ones from Ubuntu's own signed archive, so they get Ubuntu's security fixes and VMOS can
compare them with Ubuntu's security lists. A "database" in VMOS is one database with its own user inside one of those programs; it is allowed to be reached only from the machine it is
assigned to. VMOS never keeps a database password: it is shown once, when it is made or reset."""
from __future__ import annotations

import re
import secrets
import time

from .crypto import PolicyError

DB_VID = "db5e7a0b1e"                      # the database server's id inside VMOS: 10 hex digits like every machine's, so the firewall treats it as a machine
DB_ZONE = "databases"
SEVERITY = {"critical": 3, "high": 2, "warn": 1, "info": 0}


class DbError(PolicyError):
    pass


NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,30}$")
USER_RE = re.compile(r"^[a-z][a-z0-9_]{1,30}$")
WINDOW_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
RESERVED = {"postgres", "template0", "template1", "mysql", "information_schema", "performance_schema", "sys", "root", "admin", "default", "mariadb", "redis", "vmos", "public", "test", "pg_catalog",
            "replication", "backup", "monitor"}

# ---- the kinds of database ------------------------------------------------------------------------------------------------------------------------
# hosted: the database server can run it. Otherwise "why" and "instead" say what to do (shown in the wizard, never a dead end).
ENGINES = [
    {"id": "postgres", "name": "PostgreSQL", "kind": "Relational (SQL)", "hosted": True, "port": 5432, "svc": "postgres", "src": ["postgresql-16", "postgresql-17", "postgresql-18", "postgresql-15", "postgresql-14", "postgresql-common"],
     "blurb": "The careful, do-everything SQL database. A very good default for new software.",
     "good_for": ["Nextcloud, Gitea, GitLab, Keycloak, Grafana, Matomo", "Programs you write yourself", "Anything that needs reliable data and good reporting"],
     "tools": "psql"},
    {"id": "mariadb", "name": "MariaDB (MySQL-compatible)", "kind": "Relational (SQL)", "hosted": True, "port": 3306, "svc": "mysql", "src": ["mariadb", "mariadb-10.11", "mariadb-11.4", "mariadb-11.8", "mariadb-12.0"],
     "blurb": "The most common database for websites. Programs that ask for MySQL work with it.",
     "good_for": ["WordPress, Joomla, Drupal, Moodle, MediaWiki, phpMyAdmin", "Older PHP web sites", "Programs whose installer says “MySQL”"],
     "tools": "mariadb"},
    {"id": "redis", "name": "Redis (fast key-value store)", "kind": "Key-value and cache", "hosted": True, "port": 6379, "svc": "redis", "src": ["redis", "valkey"],
     "blurb": "Keeps small pieces of data in memory so that a busy app answers fast. Used for sessions, queues and caches.",
     "good_for": ["Nextcloud and WordPress speed-ups", "Session storage and job queues", "Anything that says “Redis cache”"],
     "tools": "redis-cli"},
    {"id": "mssql", "name": "Microsoft SQL Server", "kind": "Relational (SQL)", "hosted": False, "port": 1433, "svc": "mssql", "src": [],
     "blurb": "Microsoft's database. Needed by SharePoint, many Windows business programs and ASP.NET sites.",
     "why": "Microsoft's licence does not let Yado One ship or run it for you, and it is not in Ubuntu's archive.",
     "instead": "Install SQL Server (Express is free) inside the Windows machine that needs it, or on a machine of its own, then use the “An app needs a database” set-up on Share & network to allow only the app to reach it.",
     "good_for": ["SharePoint, Dynamics, many Windows business programs", "ASP.NET sites"]},
    {"id": "mongodb", "name": "MongoDB", "kind": "Document", "hosted": False, "port": 27017, "svc": "", "src": [],
     "blurb": "Stores flexible, JSON-like documents instead of tables.",
     "why": "MongoDB's licence (SSPL) keeps it out of Ubuntu's archive, so Yado One cannot get it from the one signed source it trusts.",
     "instead": "Run it inside a machine of its own, or choose PostgreSQL, which stores JSON documents well too.",
     "good_for": ["Node.js apps that were written for it", "Rocket.Chat, Graylog"]},
    {"id": "elasticsearch", "name": "Elasticsearch / OpenSearch", "kind": "Search", "hosted": False, "port": 9200, "svc": "", "src": [],
     "blurb": "Search engine for logs and text. Used by log tools and some wikis and shops.",
     "why": "It is not in Ubuntu's archive and its vendors' installers are not signed by Ubuntu.",
     "instead": "Run it in a machine of its own with the vendor's installer. Allow only the app to reach it from Share & network.",
     "good_for": ["Graylog, Magento, large wikis"]},
    {"id": "influxdb", "name": "InfluxDB / time-series", "kind": "Time-series", "hosted": False, "port": 8086, "svc": "", "src": [],
     "blurb": "Stores measurements over time (temperatures, server load, sensors).",
     "why": "Not in Ubuntu's archive.", "instead": "Run it in a machine of its own, or use PostgreSQL for small amounts of data.", "good_for": ["Grafana dashboards, Home Assistant history"]},
    {"id": "cassandra", "name": "Apache Cassandra", "kind": "Wide-column", "hosted": False, "port": 9042, "svc": "", "src": [],
     "blurb": "For very large data spread over many servers.", "why": "Meant for clusters of machines, not for one small server.", "instead": "PostgreSQL covers nearly every need on a single server.", "good_for": []},
    {"id": "neo4j", "name": "Neo4j", "kind": "Graph", "hosted": False, "port": 7687, "svc": "", "src": [],
     "blurb": "Stores things and how they connect (people, networks, recommendations).", "why": "Not in Ubuntu's archive.", "instead": "Run it in a machine of its own.", "good_for": []},
    {"id": "couchdb", "name": "Apache CouchDB", "kind": "Document", "hosted": False, "port": 5984, "svc": "", "src": [],
     "blurb": "Document database that synchronises between devices.", "why": "Not in Ubuntu's archive.", "instead": "Run it in a machine of its own.", "good_for": []},
    {"id": "sqlite", "name": "SQLite (a file inside the app)", "kind": "Built into the app", "hosted": False, "port": 0, "svc": "", "src": [],
     "blurb": "Needs no server at all: the app keeps its data in one file. Many small apps use it by default.",
     "why": "There is nothing to set up: it is part of the app.", "instead": "If the app offers a choice, pick PostgreSQL or MariaDB once more than a few people use it; SQLite is fine for one person.", "good_for": ["Small tools, personal sites"]},
]
ENGINE = {e["id"]: e for e in ENGINES}
KINDS_ORDER = ["Relational (SQL)", "Key-value and cache", "Document", "Search", "Time-series", "Graph", "Wide-column", "Built into the app"]


def engine(eid: str) -> dict:
    e = ENGINE.get(str(eid))
    if not e:
        raise DbError("That kind of database is not known.")
    return e


def hosted(eid: str) -> bool:
    return bool(ENGINE.get(str(eid), {}).get("hosted"))


# ---- the apps that need a database ---------------------------------------------------------------------------------------------------------------
# match: lower-case words looked for in the names of what is installed on the machine (Linux package names, Windows program names).
# needs: the kinds of database it can use, best first. db/user: suggested names. steps: what to do on the machine, with {host} {port} {db} {user} {password}.
def _s(*lines):
    return list(lines)


APPS = [
    {"id": "wordpress", "name": "WordPress", "kind": "Web site", "match": ["wordpress", "wp-cli"], "needs": ["mariadb"], "db": "wordpress", "also": ["redis"],
     "steps": _s("Open the file wp-config.php (in the WordPress folder, usually /var/www/html/wp-config.php).",
                 "Set these four lines, and change the host line to the address with the port:  define('DB_NAME','{db}');  define('DB_USER','{user}');  define('DB_PASSWORD','{password}');  define('DB_HOST','{host}:{port}');",
                 "To make the connection encrypted add this line:  define('MYSQL_CLIENT_FLAGS', MYSQLI_CLIENT_SSL);",
                 "Reload the site. If WordPress says “Error establishing a database connection”, the machine cannot reach the database yet: see the check below.")},
    {"id": "nextcloud", "name": "Nextcloud", "kind": "Files and sharing", "match": ["nextcloud"], "needs": ["postgres", "mariadb"], "db": "nextcloud", "also": ["redis"],
     "steps": _s("On the Nextcloud machine run (one line):  sudo -u www-data php /var/www/nextcloud/occ maintenance:install --database {dbtype} --database-host {host}:{port} --database-name {db} --database-user {user} --database-pass '{password}' --admin-user admin",
                 "If Nextcloud is already installed with another database, move it with:  sudo -u www-data php occ db:convert-type --all-apps --password '{password}' {dbtype} {user} {host}:{port} {db}",
                 "Nextcloud tells you the admin password it made; keep it.")},
    {"id": "gitea", "name": "Gitea / Forgejo", "kind": "Code hosting", "match": ["gitea", "forgejo"], "needs": ["postgres", "mariadb"], "db": "gitea",
     "steps": _s("Open app.ini (usually /etc/gitea/app.ini) and set the [database] section:", "DB_TYPE = {gitea_type}", "HOST = {host}:{port}", "NAME = {db}", "USER = {user}", "PASSWD = {password}", "SSL_MODE = {gitea_ssl}",
                 "Restart it:  sudo systemctl restart gitea")},
    {"id": "gitlab", "name": "GitLab", "kind": "Code hosting", "match": ["gitlab"], "needs": ["postgres"], "db": "gitlabhq_production", "user": "gitlab",
     "steps": _s("Open /etc/gitlab/gitlab.rb and set:", "postgresql['enable'] = false", "gitlab_rails['db_adapter'] = 'postgresql'", "gitlab_rails['db_host'] = '{host}'", "gitlab_rails['db_port'] = {port}",
                 "gitlab_rails['db_database'] = '{db}'", "gitlab_rails['db_username'] = '{user}'", "gitlab_rails['db_password'] = '{password}'", "Apply it:  sudo gitlab-ctl reconfigure",
                 "GitLab needs the pg_trgm and btree_gist extensions; the database server makes them for this database.")},
    {"id": "keycloak", "name": "Keycloak", "kind": "Sign-in service", "match": ["keycloak"], "needs": ["postgres", "mariadb"], "db": "keycloak",
     "steps": _s("Set these in keycloak.conf (or as environment variables):", "db={dbtype}", "db-url=jdbc:{jdbc}://{host}:{port}/{db}", "db-username={user}", "db-password={password}", "Then run:  bin/kc.sh build  and start it again.")},
    {"id": "grafana", "name": "Grafana", "kind": "Dashboards", "match": ["grafana"], "needs": ["postgres", "mariadb"], "db": "grafana",
     "steps": _s("In grafana.ini (usually /etc/grafana/grafana.ini) set the [database] section:", "type = {grafana_type}", "host = {host}:{port}", "name = {db}", "user = {user}", "password = \"\"\"{password}\"\"\"", "ssl_mode = {gitea_ssl}",
                 "Restart it:  sudo systemctl restart grafana-server")},
    {"id": "matomo", "name": "Matomo", "kind": "Web statistics", "match": ["matomo", "piwik"], "needs": ["mariadb"], "db": "matomo",
     "steps": _s("Open the Matomo installer in a browser. On “Database Setup” enter:", "Database Server: {host}", "Port: {port}", "Login: {user}", "Password: {password}", "Database Name: {db}", "Adapter: MYSQLI")},
    {"id": "joomla", "name": "Joomla", "kind": "Web site", "match": ["joomla"], "needs": ["mariadb"], "db": "joomla",
     "steps": _s("In the Joomla installer choose Database Type “MySQLi” and enter:", "Host Name: {host}:{port}", "Username: {user}", "Password: {password}", "Database Name: {db}")},
    {"id": "drupal", "name": "Drupal", "kind": "Web site", "match": ["drupal"], "needs": ["postgres", "mariadb"], "db": "drupal",
     "steps": _s("In the Drupal installer choose the database type and enter:", "Database name: {db}", "Database username: {user}", "Database password: {password}", "Under Advanced options: Host {host}, Port {port}")},
    {"id": "moodle", "name": "Moodle", "kind": "Learning", "match": ["moodle"], "needs": ["mariadb", "postgres"], "db": "moodle",
     "steps": _s("In config.php set:", "$CFG->dbtype = '{moodle_type}';", "$CFG->dbhost = '{host}';", "$CFG->dbname = '{db}';", "$CFG->dbuser = '{user}';", "$CFG->dbpass = '{password}';", "$CFG->dboptions = ['dbport' => {port}];")},
    {"id": "mediawiki", "name": "MediaWiki", "kind": "Wiki", "match": ["mediawiki"], "needs": ["mariadb", "postgres"], "db": "mediawiki",
     "steps": _s("In LocalSettings.php set:", "$wgDBtype = '{mw_type}';", "$wgDBserver = '{host}:{port}';", "$wgDBname = '{db}';", "$wgDBuser = '{user}';", "$wgDBpassword = '{password}';")},
    {"id": "zabbix", "name": "Zabbix", "kind": "Monitoring", "match": ["zabbix"], "needs": ["postgres", "mariadb"], "db": "zabbix",
     "steps": _s("In /etc/zabbix/zabbix_server.conf set:", "DBHost={host}", "DBName={db}", "DBUser={user}", "DBPassword={password}", "DBPort={port}", "Also give the web front end the same values in its setup page. Restart:  sudo systemctl restart zabbix-server")},
    {"id": "odoo", "name": "Odoo", "kind": "Business software", "match": ["odoo"], "needs": ["postgres"], "db": "odoo",
     "steps": _s("In odoo.conf set:", "db_host = {host}", "db_port = {port}", "db_user = {user}", "db_password = {password}", "db_name = {db}", "Restart:  sudo systemctl restart odoo")},
    {"id": "redmine", "name": "Redmine", "kind": "Project tracking", "match": ["redmine"], "needs": ["postgres", "mariadb"], "db": "redmine",
     "steps": _s("In config/database.yml set the production section:", "adapter: {rails_adapter}", "host: {host}", "port: {port}", "database: {db}", "username: {user}", "password: \"{password}\"", "Then:  RAILS_ENV=production bundle exec rake db:migrate")},
    {"id": "vaultwarden", "name": "Vaultwarden", "kind": "Password manager", "match": ["vaultwarden", "bitwarden_rs"], "needs": ["postgres", "mariadb"], "db": "vaultwarden",
     "steps": _s("Set this environment variable (or in its .env file):", "DATABASE_URL={url}", "Restart it.")},
    {"id": "mattermost", "name": "Mattermost", "kind": "Team chat", "match": ["mattermost"], "needs": ["postgres", "mariadb"], "db": "mattermost",
     "steps": _s("In config.json, under SqlSettings, set:", "\"DriverName\": \"{mm_type}\",", "\"DataSource\": \"{mm_dsn}\"", "Restart it.")},
    {"id": "phpmyadmin", "name": "phpMyAdmin", "kind": "Database tool", "match": ["phpmyadmin"], "needs": ["mariadb"], "db": "pma_demo",
     "steps": _s("In config.inc.php set:", "$cfg['Servers'][1]['host'] = '{host}';", "$cfg['Servers'][1]['port'] = '{port}';", "$cfg['Servers'][1]['ssl'] = true;", "Sign in with the user and password above.")},
    {"id": "homeassistant", "name": "Home Assistant", "kind": "Home automation", "match": ["home-assistant", "homeassistant"], "needs": ["postgres", "mariadb"], "db": "homeassistant",
     "steps": _s("In configuration.yaml add:", "recorder:", "  db_url: {url}", "Restart Home Assistant.")},
    {"id": "paperless", "name": "Paperless-ngx", "kind": "Documents", "match": ["paperless"], "needs": ["postgres", "mariadb"], "db": "paperless",
     "steps": _s("Set in paperless.conf (or the environment):", "PAPERLESS_DBHOST={host}", "PAPERLESS_DBPORT={port}", "PAPERLESS_DBNAME={db}", "PAPERLESS_DBUSER={user}", "PAPERLESS_DBPASS={password}", "Restart it.")},
    {"id": "jira", "name": "Jira / Confluence", "kind": "Project tracking", "match": ["atlassian", "jira", "confluence"], "needs": ["postgres", "mariadb"], "db": "atlassian",
     "steps": _s("In the Atlassian set-up wizard choose “My own database” and the type below, then enter:", "Hostname: {host}", "Port: {port}", "Database name: {db}", "Username: {user}", "Password: {password}",
                 "Atlassian asks for a UTF-8 database; the database server makes it that way.")},
    {"id": "iis-dotnet", "name": "ASP.NET sites (IIS)", "kind": "Windows web site", "match": ["internet information services", "iis ", "asp.net", ".net core hosting", "aspnet"], "needs": ["postgres", "mariadb"], "db": "webapp",
     "steps": _s("Put the connection string below in the site's appsettings.json (ConnectionStrings) or web.config. If the app was written for SQL Server it needs changes first: see the note.", "{url}",
                 "Programs written only for Microsoft SQL Server cannot use this database server: see “Microsoft SQL Server” in the list.")},
]
APP = {a["id"]: a for a in APPS}

# What to do on the machine to put an app into its own maintenance mode (so that people see a friendly page while the database is closed), and to take it out again.
APP_MAINT = {
    "wordpress": ("wp maintenance-mode activate", "wp maintenance-mode deactivate", "WP-CLI, run in the WordPress folder."),
    "nextcloud": ("sudo -u www-data php /var/www/nextcloud/occ maintenance:mode --on", "sudo -u www-data php /var/www/nextcloud/occ maintenance:mode --off", ""),
    "moodle": ("php admin/cli/maintenance.php --enable", "php admin/cli/maintenance.php --disable", "Run in the Moodle folder."),
    "drupal": ("drush state:set system.maintenance_mode 1 --input-format=integer", "drush state:set system.maintenance_mode 0 --input-format=integer", "Run in the Drupal folder."),
    "mediawiki": ("Add this line to LocalSettings.php:  $wgReadOnly = 'Database maintenance';", "Remove that line again.", "The wiki stays readable but nobody can edit."),
    "gitea": ("sudo systemctl stop gitea", "sudo systemctl start gitea", ""),
    "gitlab": ("sudo gitlab-ctl stop puma && sudo gitlab-ctl stop sidekiq", "sudo gitlab-ctl start", ""),
    "keycloak": ("sudo systemctl stop keycloak", "sudo systemctl start keycloak", ""),
    "grafana": ("sudo systemctl stop grafana-server", "sudo systemctl start grafana-server", ""),
    "zabbix": ("sudo systemctl stop zabbix-server", "sudo systemctl start zabbix-server", ""),
    "odoo": ("sudo systemctl stop odoo", "sudo systemctl start odoo", ""),
    "vaultwarden": ("sudo systemctl stop vaultwarden", "sudo systemctl start vaultwarden", ""),
    "mattermost": ("sudo systemctl stop mattermost", "sudo systemctl start mattermost", ""),
    "paperless": ("sudo systemctl stop paperless-webserver paperless-consumer", "sudo systemctl start paperless-webserver paperless-consumer", ""),
    "homeassistant": ("sudo systemctl stop home-assistant@homeassistant", "sudo systemctl start home-assistant@homeassistant", "The name of the service depends on how it was installed."),
}


def maint_mode(app_id: str):
    """The commands that put an app into maintenance mode and out of it. None when no app is named; a general note for an app that has no known command."""
    if not app_id or app_id not in APP:
        return None
    a = APP[app_id]
    c = APP_MAINT.get(app_id)
    if c:
        return {"app": a["name"], "on": c[0], "off": c[1], "note": c[2]}
    return {"app": a["name"], "on": "", "off": "", "note": f"Stop {a['name']} (or its service) while the database is closed, and start it again afterwards."}

# Programs that are only a sign that SOME database is wanted: PHP's database drivers and the like. They add a hint, never a certain match.
HINTS = [("php-mysql", "mariadb"), ("php8.3-mysql", "mariadb"), ("php-pgsql", "postgres"), ("php8.3-pgsql", "postgres"), ("python3-psycopg2", "postgres"), ("libpq", "postgres"), ("mysql-client", "mariadb"),
         ("mariadb-client", "mariadb"), ("postgresql-client", "postgres"), ("redis-tools", "redis"), ("php-redis", "redis"), ("python3-redis", "redis")]


def detect_apps(items: list[dict], os_family: str = "") -> list[dict]:
    """What on a machine needs a database, from its list of installed software (the same list the vulnerability check reads). Returns [{app, name, found, needs, certain}]."""
    names = [(str(i.get("n") or "").lower(), str(i.get("v") or "")) for i in items if isinstance(i, dict)]
    out, seen = [], set()
    for app in APPS:
        hit = next(((n, v) for n, v in names if any(m in n for m in app["match"])), None)
        if hit and app["id"] not in seen:
            seen.add(app["id"])
            out.append({"app": app["id"], "name": app["name"], "kind": app["kind"], "found": hit[0][:80], "version": hit[1][:40], "needs": [e for e in app["needs"] if hosted(e)] or app["needs"], "certain": True})
    hints = []
    for pat, eng in HINTS:
        if any(pat in n for n, _ in names) and eng not in hints:
            hints.append(eng)
    if hints and not out:
        out.append({"app": "", "name": "Software that talks to a database", "kind": "Hint", "found": ", ".join(hints), "version": "", "needs": hints, "certain": False})
    return out


# ---- names, passwords ---------------------------------------------------------------------------------------------------------------------------------
def check_name(name: str, what="database") -> str:
    n = str(name or "").strip().lower()
    if not NAME_RE.match(n):
        raise DbError(f"The {what} name must start with a letter and use only small letters, digits and _ (2 to 31 characters).")
    if n in RESERVED:
        raise DbError(f"“{n}” is reserved by the database program. Choose another name.")
    return n


def suggest_name(base: str, taken: set) -> str:
    b = re.sub(r"[^a-z0-9_]", "_", str(base or "db").lower()).strip("_")[:24] or "db"
    if not b[0].isalpha():
        b = "db_" + b
    if b in RESERVED:
        b += "_db"
    n, i = b, 2
    while n in taken:
        n, i = f"{b}_{i}", i + 1
    return n


def make_password() -> str:
    """Letters and digits only (28 of them, about 165 bits): safe inside a web address, a shell line or a config file with no quoting."""
    a = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "".join(secrets.choice(a) for _ in range(28))


def alert(aid, level, title, detail="", fix="", cve=""):
    return {"id": aid, "level": level if level in SEVERITY else "info", "title": title[:140], "detail": detail[:600], "fix": fix[:400], "cve": cve}


# ---- how an app or a person connects ----------------------------------------------------------------------------------------------------------------
def _dbtype(eid):
    return {"postgres": "pgsql", "mariadb": "mysql"}.get(eid, eid)


def connection(eid: str, host: str, db: str, user: str, password: str = "<the password>", port: int | None = None) -> dict:
    """The facts and the ready-to-copy forms of a connection. TLS is always on; the certificate is the database server's own (downloadable on the page)."""
    e = engine(eid)
    port = int(port or e["port"])
    pw = password or "<the password>"
    if eid == "postgres":
        url = f"postgresql://{user}:{pw}@{host}:{port}/{db}?sslmode=require"
        test_l = f"PGPASSWORD='{pw}' psql \"host={host} port={port} dbname={db} user={user} sslmode=require\" -c 'select version();'"
        test_w = f"$env:PGPASSWORD='{pw}'; psql \"host={host} port={port} dbname={db} user={user} sslmode=require\" -c \"select version();\""
        tool = "psql (package postgresql-client)"
    elif eid == "mariadb":
        url = f"mysql://{user}:{pw}@{host}:{port}/{db}?ssl-mode=REQUIRED"
        test_l = f"mariadb -h {host} -P {port} -u {user} -p'{pw}' --ssl {db} -e 'select version();'"
        test_w = f"mariadb -h {host} -P {port} -u {user} -p\"{pw}\" --ssl {db} -e \"select version();\""
        tool = "mariadb (package mariadb-client)"
    elif eid == "redis":
        url = f"rediss://{user}:{pw}@{host}:{port}/0"
        test_l = f"redis-cli --tls --insecure -h {host} -p {port} --user {user} --pass '{pw}' ping"
        test_w = f"redis-cli --tls --insecure -h {host} -p {port} --user {user} --pass \"{pw}\" ping"
        tool = "redis-cli (package redis-tools)"
    else:
        raise DbError("Yado One does not run that kind of database.")
    return {"engine": eid, "host": host, "port": port, "database": db, "user": user, "password": pw, "url": url, "test_linux": test_l, "test_windows": test_w, "tool": tool, "tls": True,
            "prefix": (db + ":") if eid == "redis" else ""}


def app_steps(app_id: str, conn: dict) -> list[str]:
    """The lines to follow on the machine, with this connection's values put in."""
    app = APP.get(app_id)
    if not app:
        return []
    eid, c = conn["engine"], conn
    ssl_name = "require"
    vals = {"host": c["host"], "port": c["port"], "db": c["database"], "user": c["user"], "password": c["password"], "url": c["url"], "dbtype": _dbtype(eid),
            "gitea_type": {"postgres": "postgres", "mariadb": "mysql"}.get(eid, eid), "gitea_ssl": ssl_name if eid == "postgres" else "true", "grafana_type": {"postgres": "postgres", "mariadb": "mysql"}.get(eid, eid),
            "jdbc": {"postgres": "postgresql", "mariadb": "mariadb"}.get(eid, eid), "moodle_type": {"postgres": "pgsql", "mariadb": "mariadb"}.get(eid, eid), "mw_type": {"postgres": "postgres", "mariadb": "mysql"}.get(eid, eid),
            "rails_adapter": {"postgres": "postgresql", "mariadb": "mysql2"}.get(eid, eid),
            "mm_type": {"postgres": "postgres", "mariadb": "mysql"}.get(eid, eid),
            "mm_dsn": (f"postgres://{c['user']}:{c['password']}@{c['host']}:{c['port']}/{c['database']}?sslmode=require" if eid == "postgres"
                       else f"{c['user']}:{c['password']}@tcp({c['host']}:{c['port']})/{c['database']}?charset=utf8mb4,utf8&tls=true")}
    out = []
    for line in app["steps"]:
        try:
            out.append(line.format(**vals))
        except (KeyError, IndexError):
            out.append(line)
    return out


def instructions(engine_id: str, host: str, db: str, user: str, password: str, os_family: str = "", app_id: str = "", port: int | None = None) -> dict:
    """Everything a person needs on the machine's side: the values, what to do for this app (or in general), a test, and how to check the certificate."""
    c = connection(engine_id, host, db, user, password, port)
    win = os_family == "windows"
    generic = [f"Server (host): {c['host']}", f"Port: {c['port']}", f"Database: {c['database']}", f"User: {c['user']}", f"Password: {c['password']}",
               "Encryption: required (TLS). Download the database server's certificate on this page and trust it if the program offers to verify the server."]
    if engine_id == "redis":
        generic.append(f"Use the key prefix “{c['prefix']}” for everything the app stores. The user can only use keys that start with it.")
    steps = app_steps(app_id, c) if app_id else []
    test = c["test_windows"] if win else c["test_linux"]
    cert = (["Windows: double-click the downloaded certificate, choose “Install Certificate”, “Local Machine”, then place it in “Trusted Root Certification Authorities”."] if win
            else ["Linux: copy the certificate to /usr/local/share/ca-certificates/vmos-database.crt and run:  sudo update-ca-certificates"])
    return {"connection": c, "values": generic, "steps": steps, "test": test, "tool": c["tool"], "certificate": cert,
            "check": ["The machine must be allowed to reach the database server: Yado One makes that rule for you on Share & network (look for “Database: …”).",
                      f"From the machine, this should connect and print the database's version (needs {c['tool']}):", test]}


# ---- upkeep ----------------------------------------------------------------------------------------------------------------------------------------------
# quick: the app keeps running. full: the database is closed to its app while it runs (that is the "maintenance mode" of the database).
TASKS = {
    "postgres": [
        {"id": "dump", "name": "Save a copy (dump)", "what": "Writes the whole database to a file on the database server's encrypted disk and keeps the last three copies.", "level": "quick", "minutes": 5},
        {"id": "vacuum", "name": "Tidy and refresh statistics (VACUUM ANALYZE)", "what": "Frees the space of deleted rows and refreshes the numbers the database uses to choose fast ways of answering.", "level": "quick", "minutes": 5},
        {"id": "reindex", "name": "Rebuild indexes (REINDEX)", "what": "Rebuilds the indexes so that searches stay fast. The database is closed to its app while it runs.", "level": "full", "minutes": 15},
        {"id": "verify", "name": "Check for damage (amcheck)", "what": "Reads every table and index and reports any that are damaged.", "level": "full", "minutes": 15},
    ],
    "mariadb": [
        {"id": "dump", "name": "Save a copy (dump)", "what": "Writes the whole database to a compressed file on the database server's encrypted disk and keeps the last three copies.", "level": "quick", "minutes": 5},
        {"id": "analyze", "name": "Refresh statistics (ANALYZE TABLE)", "what": "Refreshes the numbers the database uses to choose fast ways of answering.", "level": "quick", "minutes": 3},
        {"id": "optimize", "name": "Rebuild tables (OPTIMIZE TABLE)", "what": "Rebuilds tables to recover space and keep them fast. The database is closed to its app while it runs.", "level": "full", "minutes": 15},
        {"id": "check", "name": "Check for damage (CHECK TABLE)", "what": "Reads every table and reports any that are damaged.", "level": "full", "minutes": 10},
    ],
    "redis": [
        {"id": "snapshot", "name": "Save to disk (snapshot)", "what": "Writes what is in memory to the encrypted disk so that nothing is lost if the server restarts.", "level": "quick", "minutes": 1},
        {"id": "rewrite", "name": "Compact the change log (AOF rewrite)", "what": "Shrinks the log of changes so that a restart is quick.", "level": "full", "minutes": 2},
        {"id": "memory", "name": "Check memory", "what": "Reports how much memory is used and whether Redis sees a problem.", "level": "quick", "minutes": 1},
    ],
}


def tasks(eid: str) -> list[dict]:
    return [dict(t) for t in TASKS.get(eid, [])]


def plan_tasks(eid: str, level: str) -> list[str]:
    """The tasks of a run: "quick" is every quick task; "full" is every task, quick ones first."""
    ts = TASKS.get(eid, [])
    if level not in ("quick", "full"):
        raise DbError("Choose quick or full maintenance.")
    return [t["id"] for t in ts if t["level"] == "quick"] + ([t["id"] for t in ts if t["level"] == "full"] if level == "full" else [])


LEVELS = {"quick": {"name": "Quick (the app keeps running)", "about": "Saves a copy and refreshes statistics. Nothing is closed."},
          "full": {"name": "Full (the app is paused)", "about": "Also rebuilds and checks. The database is closed to its app until it finishes, and the machine is shown as “in maintenance”."}}

DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def clean_schedule(s) -> dict:
    """{"on": bool, "every": "day"|"week"|"month", "day": 0-6 (week) or 1-28 (month), "time": "03:30", "level": "quick"|"full"}"""
    if not isinstance(s, dict) or not s.get("on"):
        return {"on": False, "every": "week", "day": 6, "time": "03:30", "level": "quick"}
    every = str(s.get("every") or "week")
    if every not in ("day", "week", "month"):
        raise DbError("Choose daily, weekly or monthly.")
    tm = str(s.get("time") or "03:30")
    if not WINDOW_RE.match(tm):
        raise DbError("The time must look like 03:30.")
    try:
        day = int(s.get("day", 6 if every == "week" else 1))
    except (TypeError, ValueError):
        raise DbError("The day is not a number.") from None
    if every == "week" and not 0 <= day <= 6:
        raise DbError("Pick a day of the week.")
    if every == "month" and not 1 <= day <= 28:
        raise DbError("Pick a day from 1 to 28 (every month has those).")
    level = str(s.get("level") or "quick")
    if level not in LEVELS:
        raise DbError("Choose quick or full maintenance.")
    return {"on": True, "every": every, "day": day, "time": tm, "level": level}


def next_run(s: dict, after: float) -> float:
    """The next time (seconds since 1970, local clock) a schedule is due after `after`. 0 when it is off."""
    if not s.get("on"):
        return 0.0
    hh, mm = (int(x) for x in s["time"].split(":"))
    t0 = time.localtime(after)
    for add in range(0, 62):
        d = time.localtime(time.mktime((t0.tm_year, t0.tm_mon, t0.tm_mday + add, hh, mm, 0, 0, 0, -1)))
        ts = time.mktime(d)
        if ts <= after:
            continue
        if s["every"] == "day" or (s["every"] == "week" and d.tm_wday == s["day"]) or (s["every"] == "month" and d.tm_mday == s["day"]):
            return ts
    return 0.0


def describe_schedule(s: dict) -> str:
    if not s.get("on"):
        return "Not scheduled"
    lvl = "quick" if s["level"] == "quick" else "full"
    when = {"day": "Every day", "week": f"Every {DAYS[s['day']]}", "month": f"On day {s['day']} of every month"}[s["every"]]
    return f"{when} at {s['time']} ({lvl})"


# ---- the wizard's questions -------------------------------------------------------------------------------------------------------------------------------
def recommend(needs: list[str]) -> str:
    """Which hosted kind to suggest first: the first one the app can use that VMOS can run."""
    for e in needs:
        if hosted(e):
            return e
    return "postgres"


def wizard_catalog() -> dict:
    """What the wizard page shows before anything is chosen."""
    groups = {}
    for e in ENGINES:
        groups.setdefault(e["kind"], []).append({k: e.get(k) for k in ("id", "name", "blurb", "hosted", "port", "why", "instead", "good_for")})
    return {"engines": [{"kind": k, "items": groups[k]} for k in KINDS_ORDER if k in groups],
            "apps": [{"id": a["id"], "name": a["name"], "kind": a["kind"], "needs": a["needs"], "db": a["db"], "also": a.get("also", [])} for a in APPS],
            "tasks": {k: tasks(k) for k in TASKS}, "levels": LEVELS, "days": DAYS}
