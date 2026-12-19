title: Databases
group: People and access
lead: Databases for your machines and programs, set up by a wizard that knows what WordPress, Nextcloud, Gitea and many more need, kept healthy with one button or a schedule, and checked for security flaws around the clock.

The **Databases** page is for administrators only. It asks for the **admin password** every time you open it (it stays open for 20 minutes). If you have set up [fingerprint approval](topic:phone-app) on your phone, press **Approve on my phone** under the password box instead. Every change on the page asks for the admin password again, unless you opened an admin window, and is written to the audit log.

## One protected database server

All databases live on **one small protected machine**, the **database server**, that Yado One builds and runs for you. It is separate from your other machines and **always on**: locking Yado One or restarting Yado One does not stop it, so programs keep working. Everything on its disk is encrypted, its key is kept by Yado One in the vault, and connections to it are **always encrypted**.

It runs **PostgreSQL**, **MariaDB** (the MySQL-compatible one) and **Redis**, taken from Ubuntu's signed software. Yado One builds the server's system **once**, from Ubuntu's archive (10 to 25 minutes, with the Internet), and keeps it, so it can be used again without the Internet later. Other kinds of database (Microsoft SQL Server, MongoDB, Elasticsearch, InfluxDB, Neo4j, Cassandra, CouchDB, SQLite) are listed too, with the reason Yado One cannot run them for you and what to do instead: their licences or their sources stop Yado One from shipping them from the one signed source it trusts.

The first time, the page shows **Step 0: Set up the database server**: it checks memory, disk, the private network and the Internet, tells you in words what needs fixing, and then builds the server. You can leave the page while it builds.

## The wizard

The top of the page is the **setup wizard**. It starts with two choices.

**For a machine.** Six steps, shown at the top and ticked as you go:

1. **Machine.** Pick the machine that will use the database. Only this machine will be allowed to reach it.
2. **Software.** Press **Look inside the machine**. Yado One reads the list of installed software straight from the machine's disk (nothing is started inside it and no password is needed) and shows which programs need a database: WordPress, Nextcloud, Gitea, GitLab, Keycloak, Grafana, Matomo, Joomla, Drupal, Moodle, MediaWiki, Zabbix and more. Pick one, or choose **Something else**.
3. **Type.** The kinds of database that program can use are highlighted, the usual choice first. Kinds Yado One does not run are shown with **why not** and **instead**.
4. **Name.** Give the database a name (or leave it empty for a suggestion) and, if you like, switch on **looking after it by itself** (see Maintenance).
5. **Review.** A table and a list of exactly what Yado One will do. Nothing has changed yet.
6. **Connect.** The database is made with its own user and a long random password, **shown once**. The page then shows the exact settings to type on the machine (server, port, database, user, password), the steps for the program you chose, a test command to check the connection, the server's certificate to download, and the commands that put the program into maintenance mode.

**In advance, for later.** The same steps without choosing a machine. The database is made now and **nobody can connect to it** until you press **Give to a machine** on its row. You can name the program it is for, or leave that out.

!!! warning "Yado One never keeps the password"
    The database's password is shown once, when it is made (or when you press **New password**), and is not stored anywhere by Yado One. Copy it into your password manager. If you lose it, **New password** makes another; the old one stops working at once.

## Networking is done for you

The database server sits in **its own protected zone** (called Databases) on **Share & network**. For each machine that has a database, Yado One adds one rule, **"Machine X may use PostgreSQL on the database server"**, to the **Built in** rules. Nothing else can reach the server. When you give a database to another machine or take it back, the rules follow by themselves, in one change that either all works or leaves everything as it was. If a machine is deleted, its databases are kept but closed to everyone.

## Your databases

The list shows every database: its name and kind, **the machine and program it belongs to**, its size, how many connections it has, when it was last looked after, its schedule and its saved copies. Each row has:

- **Perform maintenance**: see below.
- **Schedule it** / **Change the schedule**.
- **Settings for the machine**: the same settings and steps as at the end of the wizard (without the password).
- **Give to a machine**, **Give to another machine** or **Take back from the machine**.
- **New password** and **Delete** (you type the database's name to confirm; its saved copies go too).

## Maintenance

Each kind of database needs different care. Yado One does the right things for each one:

| Kind | Quick (the program keeps running) | Full (the program is paused) |
|---|---|---|
| PostgreSQL | Saves a copy (dump), tidies and refreshes statistics (VACUUM ANALYZE) | Also rebuilds indexes (REINDEX) and checks for damage (amcheck) |
| MariaDB | Saves a compressed copy, refreshes statistics (ANALYZE TABLE) | Also rebuilds tables (OPTIMIZE TABLE) and checks them (CHECK TABLE) |
| Redis | Saves to disk (snapshot), checks memory | Also compacts the change log (AOF rewrite) |

Press **Perform maintenance** on a row, choose **Quick** or **Full**, read what it will do and about how long it takes, and start it. The last three saved copies are kept on the encrypted disk.

During a **full** maintenance the database is **closed to its program** (so nothing changes under the rebuild) and the machine shows **Database in maintenance** on the Machines page. To keep visitors from seeing errors, put the program into its own maintenance mode first: the dialog and the settings page show the commands for the common programs (for example `wp maintenance-mode activate` for WordPress, `occ maintenance:mode --on` for Nextcloud) and for the afterwards. Yado One **always opens the database again**: when it finishes, when something goes wrong, and even if Yado One restarts in the middle. If it ever could not, the row says **Still closed: needs you**, Yado One keeps trying, and pressing Perform maintenance (Full) opens it as its last step.

**Scheduling.** **Schedule it** lets Yado One do this by itself: every day, week or month, at a quiet time, quick or full. No password is needed when the time comes, and a scheduled run never touches the firewall. If Yado One was off at that time and is more than six hours late, the run is skipped, not run at a busy time. One database is looked after at a time.

## If something goes wrong: Reset to default

If the set-up stops (the card says **Something stopped the set-up**, for example because Yado One was restarted or lost power while the server's system was being built) you have two buttons:

- **Try again** carries on where it stopped.
- **Reset to default** clears the message and whatever was half-made, shows the first page again, and builds the server's system **from scratch** next time. Use it if **Try again** stops the same way.

Once the server is working, **The database server** card has **Reset this page to default**. It clears stuck messages and warnings, forgets half-finished choices in the wizard, and checks everything again.

**No database is ever touched by a reset.** Your databases, their data, their passwords, the firewall rules and the restore points stay exactly as they were. Both buttons ask for the admin password and are written to the audit log. A reset waits (and says so) while an update, a maintenance or a build is running.

If a build is cut short, Yado One notices the next time: it starts again from a clean base system and repairs half-installed software, instead of building on top of something unfinished.

## Security and patches

Databases are a favourite target, so the page watches them for you:

- Every few hours (6 by default) Yado One compares the programs on the database server with **Ubuntu's security lists** for PostgreSQL, MariaDB and Redis. A flaw with **no fix yet** is shown in plain words with its reference number, and until the fix exists only the machines you chose can reach the server, over encrypted connections.
- It also notices things that look wrong: a machine that moved or was deleted, firewall rules that no longer match the databases, a database nobody has saved a copy of, a maintenance that did not finish, and a failed self-test.
- **Apply patch** builds a newer system for the database server, saves a **restore point**, switches to it, and tests it. **If the test fails, Yado One goes back by itself.** With automatic fixes on (the default) the same happens by itself at your update time, sooner for urgent ones.
- **The database server** card has the self-test (which really tries to connect without a password and must fail), **Repair the links**, **Restore points** (a picture of the whole server, taken daily and before every update) and the settings.

!!! note "What the preview shows"
    In the Hot Staging Zone the whole page works with made-up answers so you can try every step: nothing real is made, and the buttons that need the real server (**Apply patch**, restore points) say so.
