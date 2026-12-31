// Directory Services: Advanced Services. A catalog of the less common corners of Active Directory (vmos/diradvanced.py), each its own card: a plain-words
// explainer, a guided wizard for what Yado One can do for you, and a "Manually configure" section with the exact command for anyone who would rather run it
// themselves. Only what Samba's own directory can actually do is shown as ready to use; anything that needs more than one domain controller, or simply is not
// built yet, says so plainly instead of pretending to work.
import { h, icon, clear, toast, copyText, askAdmin } from "../dom.js";
import { api } from "../api.js";

const note = (kind, ...kids) => h("div", { class: `dir-note ${kind}`, role: kind === "bad" ? "alert" : "note" }, icon(kind === "bad" || kind === "warn" ? "alert" : kind === "ok" ? "check" : "info", 18), h("div", {}, ...kids));
const field = (label, input) => h("div", { class: "adv-field" }, h("label", {}, label), input);
const selectEl = (opts, val, onChange) => h("select", { class: "input", value: val, onchange: (e) => onChange(e.target.value) }, opts.map((o) => h("option", { value: o }, o)));
const codeBlock = (text) => h("div", { class: "adv-code" }, h("code", {}, text), h("button", { class: "btn sm ghost", type: "button", onclick: () => copyText(text) }, icon("copy", 14), "Copy"));
const fmtT = (t) => { try { return new Date(t).toLocaleString(); } catch { return t || "–"; } };

const TILE_ICON = { dns: "globe", auditing: "list", recovery: "rewind", backup: "download", delegation: "key", trusts: "share", tiering: "shield",
  password_policies: "lock", schema: "cube", service_accounts: "user", sites: "net", fsmo: "clock", replication: "refresh", dcpromo: "drive" };
const RECORD_HELP = { A: "Points a name straight at an IPv4 address — the most common record, for a device that is always at the same address.",
  CNAME: "An alias: this name is really just another name for a different name (for example, intranet is really dc1.corp.local).",
  PTR: "A reverse record: given an address, this is the name it belongs to. Needs a reverse lookup zone (below) to already exist.",
  TXT: "A short line of text attached to a name. Mail and verification systems sometimes ask for one." };

export function mountAdvanced(host, { goDirectory } = {}) {
  let dead = false, cat = null, open = "";
  const root = h("div", { class: "stack", style: { gap: "20px" } });
  host.append(root);

  async function start() {
    try { cat = await api("/api/directory/advanced"); } catch (e) { clear(root).append(note("bad", e.message)); return; }
    if (!dead) draw();
  }

  function draw() {
    if (!cat) return;
    const c = open && cat.catalog.find((x) => x.id === open && x.selectable);
    if (c) return drawService(c);
    open = "";
    drawGrid();
  }

  function tile(c) {
    const body = [icon(TILE_ICON[c.id] || "info", 22), h("b", {}, c.title), h("small", {}, c.summary)];
    if (c.selectable) return h("button", { class: "st-opt adv-tile", type: "button", onclick: () => { open = c.id; draw(); scrollTo(0, 0); } }, ...body, h("span", { class: "chip ok" }, "Ready"));
    return h("div", { class: "st-opt adv-tile off" }, ...body,
      h("span", { class: `chip ${c.status === "soon" ? "" : "warn"}` }, c.status === "soon" ? "Coming soon" : "Needs more than one domain controller"),
      c.reason ? h("div", { class: "hint" }, c.reason) : null);
  }

  function drawGrid() {
    clear(root).append(
      h("div", { class: "card" }, h("h2", {}, "Advanced Services"),
        h("p", { class: "muted" }, "The less common corners of Active Directory. Yado One only shows what Samba's own directory can actually do, with a plain "
          + "explainer and a guided wizard for each — never a setting that looks real but does nothing. Pick a card to open it.")),
      cat.demo ? note("info", "This is a preview: what you see here is made-up, so the page has something to show.") : null,
      cat.needs_update ? note("warn", h("b", {}, "DNS needs a newer system disc before it can be browsed here. "),
        "The directory server was built before it could do that — Auditing and the rest of this page already work. Open the Directory tab, press “Build a newer system disc” "
        + "(it takes 10 to 25 minutes and nothing is interrupted), then “Switch to the newer system”.", goDirectory ? h("div", { style: { marginTop: "8px" } }, h("button", { class: "btn sm", type: "button", onclick: goDirectory }, "Go to the Directory tab")) : null) : null,
      h("div", { class: "st-opts" }, cat.catalog.map(tile)));
  }

  function drawService(c) {
    const learn = c.learn ? h("p", {}, h("a", { href: c.learn.url, target: "_blank", rel: "noopener" }, c.learn.label, " ", icon("up", 13))) : null;
    const headCard = h("div", { class: "card" }, h("button", { class: "btn ghost sm", type: "button", onclick: () => { open = ""; draw(); scrollTo(0, 0); } }, "← Back to Advanced Services"),
      h("h2", {}, c.title), h("p", {}, c.detail), learn);
    clear(root).append(headCard, c.id === "dns" ? dnsService() : c.id === "auditing" ? auditService() : c.id === "trusts" ? trustsService()
      : c.id === "tiering" ? privilegedService() : c.id === "password_policies" ? pwdPolicyService() : c.id === "backup" ? backupService()
      : c.id === "recovery" ? recoveryService() : c.id === "schema" ? schemaService()
      : c.id === "service_accounts" ? serviceAccountsService() : h("div"));
  }

  // ---- DNS ------------------------------------------------------------------------------------------------------------------------
  function dnsService() {
    let dnsUser = "administrator", dnsPw = "", zoneSel = "";
    let testName = "", testType = "A";
    let addZone = "", addType = "A", addLabel = "", addValue = "";
    let zoneNewName = "", zoneCidr = "";

    const zoneResult = h("div"), recordsBox = h("div");
    const browse = h("div", { class: "card" }, h("h3", {}, "Browse your DNS zones and records"),
      note("info", "Samba's own DNS management always checks the domain Administrator's password, even to look — there is no way around it. It is used once, "
        + "for this request, and never stored by Yado One."),
      h("div", { class: "adv-row" },
        field("Administrator account", h("input", { class: "input", value: dnsUser, autocomplete: "off", spellcheck: "false", oninput: (e) => { dnsUser = e.target.value; } })),
        field("Administrator password", h("input", { class: "input", type: "password", autocomplete: "off", oninput: (e) => { dnsPw = e.target.value; } })),
        h("button", { class: "btn", type: "button", onclick: loadZones }, "Show my DNS zones")),
      zoneResult, recordsBox);

    async function loadZones() {
      if (!dnsPw) return toast("Type the Administrator password.", "error");
      clear(zoneResult).append(note("info", "Asking the directory server…")); clear(recordsBox);
      try { const r = await api("/api/directory/advanced/dns/zones", { user: dnsUser, password: dnsPw }); drawZones(r.zones); } catch (e) { clear(zoneResult).append(note("bad", e.message)); }
    }
    function drawZones(zones) {
      clear(zoneResult).append(zones.length
        ? h("div", { class: "row", style: { flexWrap: "wrap", gap: "8px" } }, zones.map((z) => h("button", { class: `btn sm ${zoneSel === z ? "primary" : "ghost"}`, type: "button", onclick: () => { zoneSel = z; loadRecords(); } }, z)))
        : note("info", "No zones were found."));
    }
    async function loadRecords() {
      clear(recordsBox).append(note("info", "Reading " + zoneSel + "…"));
      try { const r = await api("/api/directory/advanced/dns/records", { zone: zoneSel, user: dnsUser, password: dnsPw }); drawRecords(r.records); } catch (e) { clear(recordsBox).append(note("bad", e.message)); }
    }
    function drawRecords(records) {
      if (!records.length) { clear(recordsBox).append(note("info", "No records were recognised in this zone yet.")); return; }
      clear(recordsBox).append(h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["Name", "Type", "Value"].map((x) => h("th", {}, x)))),
        h("tbody", {}, records.map((r) => h("tr", {}, h("td", {}, h("b", {}, r.name)), h("td", {}, r.type), h("td", {}, r.value))))));
    }

    const testOut = h("div");
    const test = h("div", { class: "card" }, h("h3", {}, "Test a name"),
      h("p", { class: "muted" }, "Looks a name up against your own directory server, the same way a computer on your network would."),
      h("div", { class: "adv-row" },
        field("Name", h("input", { class: "input", placeholder: "dc1.corp.local", oninput: (e) => { testName = e.target.value; } })),
        field("Type", selectEl(["A", "AAAA", "CNAME", "PTR", "TXT"], testType, (v) => { testType = v; })),
        h("button", { class: "btn", type: "button", onclick: runTest }, "Test")),
      testOut);
    async function runTest() {
      if (!testName.trim()) return toast("Type a name to look up.", "error");
      clear(testOut).append(note("info", "Looking it up…"));
      try { const r = await api("/api/directory/advanced/dns/test", { name: testName.trim(), type: testType }); clear(testOut).append(r.ok ? note("ok", "Found: " + r.answers.join(", ")) : note("warn", "No answer — nothing is published there yet.")); }
      catch (e) { clear(testOut).append(note("bad", e.message)); }
    }

    const addHelp = h("div", { class: "hint" }, RECORD_HELP[addType]), addOut = h("div");
    const add = h("div", { class: "card" }, h("h3", {}, "Add a record"),
      h("p", { class: "muted" }, "Most records appear by themselves — a computer adds its own when it joins the domain. This is for the occasional one nothing else will add: an alias, or a device that does not update its own DNS entry."),
      h("div", { class: "adv-row" },
        field("Zone", h("input", { class: "input", placeholder: "corp.local", oninput: (e) => { addZone = e.target.value; } })),
        field("Type", selectEl(["A", "CNAME", "PTR", "TXT"], addType, (v) => { addType = v; clear(addHelp).append(RECORD_HELP[v]); })),
        field(addType === "CNAME" ? "Alias" : addType === "PTR" ? "Last number of the address" : "Name", h("input", { class: "input", oninput: (e) => { addLabel = e.target.value; } })),
        field(addType === "A" ? "Address" : addType === "CNAME" || addType === "PTR" ? "Points to" : "Text", h("input", { class: "input", oninput: (e) => { addValue = e.target.value; } })),
        h("button", { class: "btn", type: "button", onclick: planAdd }, "Get the command")),
      addHelp, addOut);
    async function planAdd() {
      try {
        const r = await api("/api/directory/advanced/dns/add-plan", { zone: addZone, type: addType, label: addLabel, value: addValue });
        clear(addOut).append(note("ok", "Run this on the directory server — the Developers page's web terminal works well — and type the real Administrator password when it asks for one:"), codeBlock(r.command));
      } catch (e) { clear(addOut).append(note("bad", e.message)); }
    }

    const zoneOut = h("div");
    const zoneCard = h("div", { class: "card" }, h("h3", {}, "Create a reverse lookup zone"),
      h("p", { class: "muted" }, "Lets a computer ask “whose address is this?” and get an answer. Not created automatically, so most domains do not have one until they are asked to add it."),
      h("div", { class: "adv-row" },
        field("Your network (for example 10.20.30.0/24)", h("input", { class: "input", placeholder: "10.20.30.0/24", oninput: (e) => { zoneCidr = e.target.value; zoneNewName = ""; } })),
        h("span", { class: "muted" }, "or"),
        field("A zone name directly", h("input", { class: "input", placeholder: "30.20.10.in-addr.arpa", oninput: (e) => { zoneNewName = e.target.value; zoneCidr = ""; } })),
        h("button", { class: "btn", type: "button", onclick: planZone }, "Get the command")),
      zoneOut);
    async function planZone() {
      try {
        const r = await api("/api/directory/advanced/dns/zone-plan", { zone: zoneNewName, reverse_of: zoneCidr });
        clear(zoneOut).append(note("ok", `This creates ${r.zone}. Run it on the directory server and type the real Administrator password when it asks for one:`), codeBlock(r.command));
      } catch (e) { clear(zoneOut).append(note("bad", e.message)); }
    }

    const manual = h("div", { class: "card" }, h("h3", {}, "Manually configure"),
      h("p", { class: "muted" }, "Prefer to do this yourself, with no wizard at all? These are the commands the wizards above produce, run directly on the directory server (the Developers page's web terminal works well). Each one asks for the domain Administrator's password."),
      h("ul", {},
        h("li", {}, codeBlock("samba-tool dns zonelist 127.0.0.1 -U administrator"), h("div", { class: "hint" }, "List the zones.")),
        h("li", {}, codeBlock("samba-tool dns query 127.0.0.1 <zone> @ ALL -U administrator"), h("div", { class: "hint" }, "List a zone's records.")),
        h("li", {}, codeBlock("samba-tool dns add 127.0.0.1 <zone> <name> A <address> -U administrator"), h("div", { class: "hint" }, "Add a record (CNAME, PTR and TXT work the same way).")),
        h("li", {}, codeBlock("samba-tool dns zonecreate 127.0.0.1 <zone> -U administrator"), h("div", { class: "hint" }, "Create a zone, including a reverse lookup zone."))));

    return h("div", { class: "stack", style: { gap: "18px" } }, browse, test, add, zoneCard, manual);
  }

  // ---- Auditing & Directory Forensics -----------------------------------------------------------------------------------------
  function auditService() {
    let kind = "auth";
    const out = h("div");
    const pills = h("div", { class: "row", style: { gap: "8px" } });
    const paintPills = () => clear(pills).append(["auth", "change"].map((k) => h("button", { class: `btn sm ${kind === k ? "primary" : "ghost"}`, type: "button", onclick: () => { kind = k; paintPills(); load(); } }, k === "auth" ? "Sign-in log" : "Change log")));
    paintPills();
    async function load() {
      clear(out).append(note("info", "Reading the log…"));
      try { const r = await api("/api/directory/advanced/auditing/" + kind); drawEvents(r.events); } catch (e) { clear(out).append(note("bad", e.message)); }
    }
    function drawEvents(events) {
      if (!events.length) { clear(out).append(note("ok", "Working — nothing has been recorded yet.")); return; }
      const recent = events.slice().reverse();
      const rows = kind === "auth"
        ? recent.map((e) => h("tr", {}, h("td", {}, fmtT(e.t)), h("td", {}, h("span", { class: `chip ${e.ok ? "ok" : "bad"}` }, e.ok ? "OK" : "Failed")), h("td", {}, e.user || "–"), h("td", {}, e.remote || "–"), h("td", {}, e.service || "–"), h("td", {}, e.how || "–")))
        : recent.map((e) => h("tr", {}, h("td", {}, fmtT(e.t)), h("td", {}, h("span", { class: `chip ${e.ok ? "ok" : "bad"}` }, e.ok ? "OK" : "Failed")),
          h("td", {}, e.group ? `${e.action || e.op || "Changed"}: ${e.group}${e.member ? " — " + e.member : ""}` : (e.op || e.type)), h("td", {}, e.remote || "–")));
      const heads = kind === "auth" ? ["When", "Result", "Account", "From", "Service", "How"] : ["When", "Result", "What changed", "From"];
      clear(out).append(note("ok", `Working — showing the last ${events.length} events.`), h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, heads.map((x) => h("th", {}, x)))), h("tbody", {}, rows)));
    }
    load();
    const manual = h("div", { class: "card" }, h("h3", {}, "Manually configure"),
      h("p", { class: "muted" }, "This page reads the same audit lines Samba already writes, as JSON, one per line, in /var/log/samba/log.samba on the directory server. "
        + "Reading that file directly — the Developers page's web terminal works well — shows exactly the same information, just less comfortably."));
    return h("div", { class: "stack", style: { gap: "18px" } },
      h("div", { class: "card" }, h("h3", {}, "Sign-ins and changes"),
        h("p", { class: "muted" }, "Every sign-in attempt, and every change to a user, group or computer, is already written here by your directory server. This page is for reading it comfortably — nothing is added or changed just by looking."),
        pills, out), manual);
  }

  // ---- Trust Relationships & Boundaries -----------------------------------------------------------------------------------------
  function trustsService() {
    const listOut = h("div");
    const list = h("div", { class: "card" }, h("h3", {}, "Trusts you already have"), listOut);
    async function loadTrusts() {
      clear(listOut).append(note("info", "Reading your domain's trusts…"));
      try {
        const r = await api("/api/directory/advanced/trusts");
        if (!r.trusts.length) { clear(listOut).append(note("ok", "Working — this domain has no trusts yet.")); return; }
        clear(listOut).append(h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["Domain", "Type", "Direction", "Transitive"].map((x) => h("th", {}, x)))),
          h("tbody", {}, r.trusts.map((t) => h("tr", {}, h("td", {}, h("b", {}, t.name)), h("td", {}, t.type), h("td", {}, t.direction), h("td", {}, t.transitive))))));
      } catch (e) { clear(listOut).append(note("bad", e.message)); }
    }
    loadTrusts();

    let domain = "", direction = "both", account = "";
    const planOut = h("div");
    const create = h("div", { class: "card" }, h("h3", {}, "Create a trust"),
      h("p", { class: "muted" }, "Connects this domain to one other domain (an “external” trust — the kind Samba supports well). This needs an administrator of the "
        + "OTHER domain at the moment it is made, so Yado One only gets the command right; running it, and answering its prompts, is up to you."),
      note("warn", h("b", {}, "Direction is easy to get backwards. "), "Even experienced administrators find Microsoft's own “incoming” and “outgoing” confusing — read ",
        h("a", { href: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc771568(v=ws.10)", target: "_blank", rel: "noopener" }, "Microsoft's explanation of trust direction"),
        " before choosing, and when unsure use “Two-way”."),
      h("div", { class: "adv-row" },
        field("The other domain's name", h("input", { class: "input", placeholder: "partner.example", oninput: (e) => { domain = e.target.value; } })),
        field("Direction", selectEl(["both", "incoming", "outgoing"], direction, (v) => { direction = v; })),
        field("The other domain's account (NETBIOS\\user)", h("input", { class: "input", placeholder: "PARTNER\\administrator", oninput: (e) => { account = e.target.value; } })),
        h("button", { class: "btn", type: "button", onclick: planCreate }, "Get the command")),
      planOut);
    async function planCreate() {
      try {
        const r = await api("/api/directory/advanced/trusts/create-plan", { domain, direction, account });
        clear(planOut).append(note("ok", "Run this on the directory server — the Developers page's web terminal works well. It will ask, in turn, for the other "
          + "domain's administrator password, and then for you to set a new trust password:"), codeBlock(r.command));
      } catch (e) { clear(planOut).append(note("bad", e.message)); }
    }

    const manual = h("div", { class: "card" }, h("h3", {}, "Manually configure"),
      h("p", { class: "muted" }, "Prefer to do this yourself, with no wizard at all? These are the same commands, run directly on the directory server."),
      h("ul", {},
        h("li", {}, codeBlock("samba-tool domain trust list"), h("div", { class: "hint" }, "List the trusts this domain already has.")),
        h("li", {}, codeBlock("samba-tool domain trust create <domain> --type=external --direction=both -U<NETBIOS>\\<user>"), h("div", { class: "hint" }, "Create an external trust."))));

    return h("div", { class: "stack", style: { gap: "18px" } }, list, create, manual);
  }

  // ---- Privileged Access & Tiering --------------------------------------------------------------------------------------------
  function privilegedService() {
    const out = h("div");
    const list = h("div", { class: "card" }, h("h3", {}, "Who is in your most powerful groups"), out);

    function flagNotes(u) {
      const bits = [];
      if (u.disabled) bits.push(note("ok", "Account is disabled"));
      if (u.password_never_expires) bits.push(note("warn", "Password never expires"));
      if (u.preauth_not_required) bits.push(note("warn", "Kerberos pre-authentication not required"));
      if (!bits.length) bits.push(note("ok", "No risk flags"));
      return h("div", { class: "stack", style: { gap: "4px" } }, ...bits);
    }

    async function load() {
      clear(out).append(note("info", "Checking your domain's privileged groups… this looks at several groups in turn, so it can take a little while."));
      try {
        const r = await api("/api/directory/advanced/privileged");
        const parts = [];
        if (r.groups_absent.length) parts.push(note("info", "Not in this domain, so nothing to check: ", h("b", {}, r.groups_absent.join(", ")), "."));
        if (!r.users.length) {
          parts.push(note("ok", "Working — no accounts found in any of the groups this page checks."));
        } else {
          parts.push(h("table", { class: "dir-table" },
            h("thead", {}, h("tr", {}, ["Account", "Member of", "Risk flags"].map((x) => h("th", {}, x)))),
            h("tbody", {}, r.users.map((u) => h("tr", {},
              h("td", {}, h("b", {}, u.user)), h("td", {}, u.groups.join(", ")), h("td", {}, flagNotes(u)))))));
        }
        clear(out).append(...parts);
      } catch (e) { clear(out).append(note("bad", e.message)); }
    }
    load();

    const why = h("div", { class: "card" }, h("h3", {}, "Why this reads group membership, not “adminCount”"),
      h("p", { class: "muted" }, "The usual shortcut Windows tools use to spot privileged accounts is a flag called “adminCount”, kept up to date by a background "
        + "job (“SDProp”) that Samba does not run. That flag can end up stale, or never get set at all — trusting it here could quietly miss a real administrator. "
        + "This page reads who is actually in each powerful group instead, which cannot go stale the same way."));

    const manual = h("div", { class: "card" }, h("h3", {}, "Manually configure"),
      h("p", { class: "muted" }, "The same checks, run directly on the directory server."),
      h("ul", {},
        h("li", {}, codeBlock('samba-tool group listmembers "Domain Admins"'), h("div", { class: "hint" }, "List members of any of the groups this page checks (Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Server Operators, Print Operators, Group Policy Creator Owners).")),
        h("li", {}, codeBlock("samba-tool user show <account>"), h("div", { class: "hint" }, "See an account's own settings, including whether its password ever expires."))));

    return h("div", { class: "stack", style: { gap: "18px" } }, list, why, manual);
  }

  // ---- Fine-Grained Password Policies (PSOs) ----------------------------------------------------------------------------------
  function pwdPolicyService() {
    let name = "", precedence = "100", target = "", complexity = "", minLen = "", histLen = "", minAge = "", maxAge = "";
    const planOut = h("div");
    const wizard = h("div", { class: "card" }, h("h3", {}, "Create a password policy"),
      h("p", { class: "muted" }, "Applies a different password rule to one account or group, instead of the one rule for the whole domain. Leave a setting blank to "
        + "use Samba's own default for it."),
      h("div", { class: "adv-row" },
        field("Policy name", h("input", { class: "input", placeholder: "Stronger-for-Admins", oninput: (e) => { name = e.target.value; } })),
        field("Precedence (lower wins)", h("input", { class: "input", type: "number", value: precedence, oninput: (e) => { precedence = e.target.value; } })),
        field("Applies to (user or group)", h("input", { class: "input", placeholder: "Domain Admins", oninput: (e) => { target = e.target.value; } }))),
      h("div", { class: "adv-row" },
        field("Complexity", selectEl(["", "on", "off"], complexity, (v) => { complexity = v; })),
        field("Minimum password length", h("input", { class: "input", type: "number", placeholder: "e.g. 14", oninput: (e) => { minLen = e.target.value; } })),
        field("Password history length", h("input", { class: "input", type: "number", placeholder: "e.g. 10", oninput: (e) => { histLen = e.target.value; } })),
        field("Minimum password age (days)", h("input", { class: "input", type: "number", placeholder: "e.g. 1", oninput: (e) => { minAge = e.target.value; } })),
        field("Maximum password age (days)", h("input", { class: "input", type: "number", placeholder: "e.g. 60", oninput: (e) => { maxAge = e.target.value; } })),
        h("button", { class: "btn", type: "button", onclick: planCreate }, "Get the commands")),
      planOut);
    async function planCreate() {
      try {
        const r = await api("/api/directory/advanced/password-policies/create-plan",
          { name, precedence, target, complexity, min_pwd_length: minLen, history_length: histLen, min_pwd_age: minAge, max_pwd_age: maxAge });
        clear(planOut).append(note("ok", "Run these on the directory server, in order — the Developers page's web terminal works well:"),
          codeBlock(r.create_command), codeBlock(r.apply_command));
      } catch (e) { clear(planOut).append(note("bad", e.message)); }
    }

    const manual = h("div", { class: "card" }, h("h3", {}, "Manually configure"),
      h("p", { class: "muted" }, "The same two steps, with every setting samba-tool supports — this page only offers the most common few."),
      h("ul", {},
        h("li", {}, codeBlock('samba-tool domain passwordsettings pso create "<name>" <precedence> [options]'), h("div", { class: "hint" }, "Run with --help to see every available option.")),
        h("li", {}, codeBlock('samba-tool domain passwordsettings pso apply "<name>" "<user-or-group>"'), h("div", { class: "hint" }, "Apply the policy.")),
        h("li", {}, codeBlock("samba-tool domain passwordsettings pso show-user <user>"), h("div", { class: "hint" }, "Check which policy actually applies to someone.")),
        h("li", {}, codeBlock('samba-tool domain passwordsettings pso delete "<name>"'), h("div", { class: "hint" }, "Remove a policy."))));

    return h("div", { class: "stack", style: { gap: "18px" } }, wizard, manual);
  }

  // ---- AD Backup & Disaster Recovery (not VMOS's own vault Backups or a machine's Restore Points -- see the catalog entry) -----
  function backupService() {
    let targetDir = "";
    const backupOut = h("div");
    const backup = h("div", { class: "card" }, h("h3", {}, "Back up your domain"),
      h("p", { class: "muted" }, "Takes a full copy of the directory's database while everything keeps running — no downtime needed."),
      h("div", { class: "adv-row" },
        field("Folder to save the backup in", h("input", { class: "input", placeholder: "/var/backups/yado-domain", oninput: (e) => { targetDir = e.target.value; } })),
        h("button", { class: "btn", type: "button", onclick: planBackup }, "Get the command")),
      backupOut);
    async function planBackup() {
      try {
        const r = await api("/api/directory/advanced/backup/online-plan", { target_dir: targetDir });
        clear(backupOut).append(note("ok", "Run this on the directory server. It will ask for the domain Administrator password:"), codeBlock(r.command),
          note("info", "The result is one file. Keep a copy of it somewhere other than this server — on a connected NAS or cloud storage in Storage, say — "
            + "so it survives whatever this server does not."));
      } catch (e) { clear(backupOut).append(note("bad", e.message)); }
    }

    let backupFile = "", newServerName = "", restoreDir = "";
    const restoreOut = h("div");
    const restore = h("div", { class: "card" }, h("h3", {}, "Restore from a backup"),
      note("warn", h("b", {}, "This is a disaster-recovery step, not a quick fix. "), "It builds the files for a ",
        h("b", {}, "brand new"), " domain controller from the backup file — it does not repair the one you already have. Use it only after this directory "
        + "server is lost or its database is confirmed corrupted, and only once you are ready to bring a new one up in its place."),
      h("div", { class: "adv-row" },
        field("The backup file", h("input", { class: "input", placeholder: "/var/backups/yado-domain/samba-backup-....tar.bz2", oninput: (e) => { backupFile = e.target.value; } })),
        field("The new server's name", h("input", { class: "input", placeholder: "dc1", oninput: (e) => { newServerName = e.target.value; } })),
        field("Folder to restore into", h("input", { class: "input", placeholder: "/var/lib/samba", oninput: (e) => { restoreDir = e.target.value; } })),
        h("button", { class: "btn", type: "button", onclick: planRestore }, "Get the command")),
      restoreOut);
    async function planRestore() {
      try {
        const r = await api("/api/directory/advanced/backup/restore-plan", { backup_file: backupFile, new_server_name: newServerName, target_dir: restoreDir });
        clear(restoreOut).append(note("ok", "Run this on the new server:"), codeBlock(r.command));
      } catch (e) { clear(restoreOut).append(note("bad", e.message)); }
    }

    const manual = h("div", { class: "card" }, h("h3", {}, "Manually configure"),
      h("p", { class: "muted" }, "The same commands, with every option samba-tool supports."),
      h("ul", {},
        h("li", {}, codeBlock("samba-tool domain backup online --targetdir=<folder> --server=<DC> -U administrator"), h("div", { class: "hint" }, "Back up a domain controller other than this one, by name.")),
        h("li", {}, codeBlock("samba-tool domain backup offline --targetdir=<folder>"), h("div", { class: "hint" }, "Back up with the directory service stopped first, instead of while it keeps running."))));

    return h("div", { class: "stack", style: { gap: "18px" } }, backup, restore, manual);
  }

  // ---- Object Recovery ------------------------------------------------------------------------------------------------------------
  const KIND_LABEL = { user: "User", group: "Group", computer: "Computer", ou: "Folder (OU)", other: "Other" };
  const fmtDel = (s) => { s = String(s || ""); return s.length >= 8 ? `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}` : (s || "–"); };

  function recoveryService() {
    const card = h("div", { class: "card" }, h("h3", {}, "In the recycle bin"));
    const body = h("div");
    card.append(body);
    async function load() {
      clear(body).append(note("info", "Reading the recycle bin…"));
      try {
        const r = await api("/api/directory/advanced/recovery");
        if (!r.objects.length) { clear(body).append(note("ok", "Nothing to restore — the recycle bin is empty.")); return; }
        clear(body).append(
          note("info", "These were deleted and are still inside their recovery window. A restored user or computer comes back disabled — re-enable it in Users and groups afterwards."),
          h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["Name", "Kind", "Deleted", "Was in", ""].map((x) => h("th", {}, x)))),
            h("tbody", {}, r.objects.map((o) => h("tr", {},
              h("td", {}, h("b", {}, o.name)), h("td", {}, KIND_LABEL[o.kind] || o.kind), h("td", {}, fmtDel(o.deleted)),
              h("td", {}, h("small", { class: "muted" }, o.from || "—")),
              h("td", {}, h("button", { class: "btn sm", type: "button", onclick: () => restore(o) }, icon("rewind", 14), "Restore")))))));
      } catch (e) { clear(body).append(note("bad", e.message)); }
    }
    async function restore(o) {
      const pw = await askAdmin(`Restore “${o.name}” to the directory. It comes back disabled; you re-enable it afterwards.`);
      if (pw == null) return;
      try {
        const r = await api("/api/directory/advanced/recovery/restore", { admin_password: pw, dn: o.dn, target: "" });
        toast(`Restored ${r.name}. It is disabled — re-enable it in Users and groups.`, "ok");
        load();
      } catch (e) { toast(e.message, "bad"); }
    }
    load();
    return card;
  }

  // ---- Schema Management ----------------------------------------------------------------------------------------------------------
  const SYNTAXES = [["string", "Text"], ["integer", "Whole number"], ["largeint", "Large number"], ["boolean", "Yes / No"], ["time", "Date and time"]];

  function schemaService() {
    const viewCard = h("div", { class: "card" }, h("h3", {}, "The building blocks"));
    const listOut = h("div");
    viewCard.append(listOut);
    let data = null, tab = "attributes", q = "";
    async function loadSchema() {
      clear(listOut).append(note("info", "Reading the schema…"));
      try { data = await api("/api/directory/advanced/schema"); paint(); } catch (e) { clear(listOut).append(note("bad", e.message)); }
    }
    function paint() {
      const all = tab === "attributes" ? data.attributes : data.classes;
      const items = all.filter((x) => !q || x.name.toLowerCase().includes(q.toLowerCase()));
      clear(listOut).append(
        h("div", { class: "adv-row" },
          h("button", { class: `btn sm ${tab === "attributes" ? "primary" : "ghost"}`, type: "button", onclick: () => { tab = "attributes"; paint(); } }, `Attributes (${data.attributes.length})`),
          h("button", { class: `btn sm ${tab === "classes" ? "primary" : "ghost"}`, type: "button", onclick: () => { tab = "classes"; paint(); } }, `Classes (${data.classes.length})`),
          h("input", { class: "input", style: { maxWidth: "220px" }, placeholder: "Search…", value: q, oninput: (e) => { q = e.target.value; paint(); } })),
        h("table", { class: "dir-table" },
          h("thead", {}, h("tr", {}, (tab === "attributes" ? ["Name", "Value", "Source"] : ["Name", "Source"]).map((x) => h("th", {}, x)))),
          h("tbody", {}, items.slice(0, 400).map((x) => h("tr", {},
            h("td", {}, h("code", {}, x.name)),
            tab === "attributes" ? h("td", {}, x.single === false ? "Multi-valued" : "Single") : null,
            h("td", {}, x.system ? h("span", { class: "chip" }, "built-in") : h("span", { class: "chip ok" }, "custom")))))),
        items.length > 400 ? h("p", { class: "hint" }, `Showing the first 400 of ${items.length}. Narrow with the search box.`) : null);
    }
    // add a custom attribute (command only — a schema change cannot be undone)
    let aName = "", aOid = "", aSyntax = "string", aSingle = true;
    const planOut = h("div");
    const addCard = h("div", { class: "card" }, h("h3", {}, "Add a custom attribute"),
      note("warn", h("b", {}, "A schema change cannot be undone. "), "It affects the whole domain for good. Yado One will not make this change for you — it builds the exact command below, which you run on the directory server, deliberately, once you are sure. You need your own registered OID (object identifier) for the attribute."),
      field("Name (lDAPDisplayName)", h("input", { class: "input", placeholder: "acmeBadgeId", oninput: (e) => { aName = e.target.value; } })),
      field("OID (your own, unique)", h("input", { class: "input", placeholder: "1.3.6.1.4.1.XXXXX.1.1", oninput: (e) => { aOid = e.target.value; } })),
      field("Kind of value", h("select", { class: "input", onchange: (e) => { aSyntax = e.target.value; } }, SYNTAXES.map(([v, l]) => h("option", { value: v }, l)))),
      h("label", { class: "adv-field", style: { flexDirection: "row", alignItems: "center", gap: "8px" } }, h("input", { type: "checkbox", checked: true, onchange: (e) => { aSingle = e.target.checked; } }), "Holds a single value (untick for multi-valued)"),
      h("button", { class: "btn", type: "button", onclick: planAdd }, "Build the command"), planOut);
    async function planAdd() {
      try {
        const r = await api("/api/directory/advanced/schema/add-plan", { name: aName, oid: aOid, syntax: aSyntax, single: aSingle });
        clear(planOut).append(note("ok", "Run this on the directory server, deliberately — a schema change cannot be undone:"), codeBlock(r.command));
      } catch (e) { clear(planOut).append(note("bad", e.message)); }
    }
    loadSchema();
    return h("div", { class: "stack", style: { gap: "18px" } }, viewCard, addCard);
  }

  // ---- Service Accounts (Linux/Unix gMSA) -----------------------------------------------------------------------------------------
  function serviceAccountsService() {
    const out = h("div", { class: "stack", style: { gap: "18px" } });
    const listCard = h("div", { class: "card" }, h("h3", {}, "Service accounts"));
    const listOut = h("div");
    listCard.append(listOut);
    const makeWrap = h("div");
    out.append(listCard, makeWrap);
    let sName = "", sHost = "", sPr = "";
    const planOut = h("div");
    async function load() {
      clear(listOut).append(note("info", "Reading service accounts…"));
      try {
        const r = await api("/api/directory/advanced/service-accounts");
        if (!r.supported) {
          clear(makeWrap);
          clear(listOut).append(note("warn", h("b", {}, `Your directory server runs Samba ${r.samba || "(unknown)"}. `),
            "Group managed service accounts need Samba 4.21 or newer. Rebuild the system disc once your Ubuntu base includes it (Directory tab → Build a newer system disc)."));
          return;
        }
        clear(listOut).append(
          note("warn", h("b", {}, "Linux and Unix services only. "), "A gMSA made on a domain Yado One set up from scratch cannot be used by Windows computers (a known Samba limitation). For a Windows service, use an ordinary account for now."),
          r.accounts.length
            ? h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["Name", "Host", "Created"].map((x) => h("th", {}, x)))),
              h("tbody", {}, r.accounts.map((s) => h("tr", {}, h("td", {}, h("b", {}, s.name)), h("td", {}, s.host || "—"), h("td", {}, fmtDel(s.created))))))
            : note("ok", "No service accounts yet — make one below."));
        makeCard();
      } catch (e) { clear(listOut).append(note("bad", e.message)); }
    }
    function makeCard() {
      clear(makeWrap).append(h("div", { class: "card" }, h("h3", {}, "Create a service account"),
        h("p", { class: "muted" }, "This builds the exact commands; you run them on the directory server. The directory keeps and rotates the password — nobody sets it. List the computers or users allowed to fetch it (a computer ends with a $)."),
        field("Name", h("input", { class: "input", placeholder: "webapp01", oninput: (e) => { sName = e.target.value; } })),
        field("DNS host name", h("input", { class: "input", placeholder: "webapp01.corp.local", oninput: (e) => { sHost = e.target.value; } })),
        field("Who may fetch the password", h("input", { class: "input", placeholder: "LINUXBOX$, another-host$", oninput: (e) => { sPr = e.target.value; } })),
        h("button", { class: "btn", type: "button", onclick: plan }, "Build the commands"), planOut));
    }
    async function plan() {
      try {
        const r = await api("/api/directory/advanced/service-accounts/create-plan", { name: sName, dns_host: sHost, principals: sPr });
        clear(planOut).append(
          note("ok", "Run these on the directory server, in order:"),
          ...r.commands.map((c) => codeBlock(c)),
          h("h4", { style: { margin: "14px 0 4px" } }, "How a Linux service gets its password"),
          h("p", { class: "hint" }, "On a listed Linux box, these fetch a Kerberos ticket and show the current password:"),
          ...r.retrieve.map((c) => codeBlock(c)));
      } catch (e) { clear(planOut).append(note("bad", e.message)); }
    }
    load();
    return out;
  }

  start();
  return { el: root, destroy() { dead = true; } };
}
