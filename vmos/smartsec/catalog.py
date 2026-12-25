"""What SmartSecurity's guards are, in plain words, and the ten sources Horizon Watch reads. Plain data: the page shows it as it is."""
from __future__ import annotations

# Each guard: id, name, what it is, what it does, how it knows (host = the server sees it from outside, sensor = needs the small program inside the machine), default on/off, and the setting it may have.
FEATURES = [
    {"id": "boot_guard", "name": "Boot Guard", "icon": "power", "needs": "sensor", "default": True,
     "what": "Checks what a machine does in its first minutes after starting.",
     "does": "A clean Windows start is a short, well-known list of programs. Boot Guard compares what starts and what talks to the Internet against that list and against what this machine normally does. Anything extra (a program started from a temporary folder, a script that runs at start, Explorer or Notepad connecting out) is flagged with the reason."},
    {"id": "egress_guard", "name": "Phone-Home Watch", "icon": "globe", "needs": "both", "default": True,
     "what": "Notices a machine talking to the Internet when it should not.",
     "does": "Windows's own programs talking to Microsoft is normal and left alone. The same programs talking to anywhere else are flagged (Explorer, Notepad, Calculator), and a program with no reason to use the Internet at all (the sign-in service, script hosts) is a strong sign the moment it connects out. Addresses on the live lists of criminal control servers, ports used by attack tools (IRC, Tor), and a steady clockwork call to the same place are flagged too. Which name goes with an address is told by the watcher, which runs inside the machine and could be made to lie, so a name only counts when Yado One's own look-up of that name leads to the same place: an address a machine merely calls “Microsoft” is judged as the address it is."},
    {"id": "script_guard", "name": "Script and Living-off-the-Land Guard", "icon": "terminal", "needs": "sensor", "default": True,
     "what": "Catches attackers using Windows's own tools.",
     "does": "Flags hidden or encoded PowerShell, code fetched and run in one line, certutil, mshta, regsvr32 and rundll32 used to fetch or run code, passwords being copied out of Windows, Defender being switched off, and Office or a browser starting a command window. How much each proves is weighed: a one-line installer from a well-known site is recorded, the same line fetching from a bare address or a throw-away name is a strong sign. A word in a file name, a web address or a log search is not a command being run, and is ignored. A script your IT runs every day can be taught as normal once, without waving every other script through. Start a maintenance window before installing software."},
    {"id": "ai_guard", "name": "AI Threat Guard", "icon": "spark", "needs": "both", "default": True,
     "what": "Watches for attacks written by AI, run by AI, or aimed at your AI tools.",
     "does": "AI-written malware changes every time, so this guard ignores what a program looks like and judges only what it does. It notes programs that quietly call AI services (malware now asks an AI what to do next, and company data can leave that way), AI agent tools running on a machine that was not set up for them, and work at machine speed (hundreds of programs or files a minute). On their own these are recorded or warned about, never a reason to cut a machine off; together with another sign they are. Programs you approve below are left alone."},
    {"id": "pattern_guard", "name": "Behaviour Engine", "icon": "pulse", "needs": "both", "default": True,
     "what": "Learns what each machine and each program normally does with data, and notices when one asks for or sends more than it needs.",
     "does": "For every machine, and for every program on it, Yado One keeps a small picture of normal life: the places it gets data from and sends data to, and the most it ever moved at a time. Calculator fetches a few kilobytes of exchange rates from Microsoft; if it takes fifty megabytes, sends two megabytes anywhere, or deals with a place it never dealt with, that is flagged, however clean the program looks. The same goes for a lot of data going to a place a machine never sent to, a slow leak in small pieces over days, a little sent to a different new place every few minutes that adds up over the day, megabytes of name look-ups (data can be carried out inside them), a program first seen today that sends a lot, a lot gathered from your own network and then sent out, and a watcher that goes silent (which can never be taught as normal). The amounts are counted at the firewall, not inside the machine, so nothing in the machine can make them look smaller. Meetings and calls are told from uploads by their shape, but only as far as a call can really go: more than any call moves, or “calls” all day with a place it only just met, are asked about. What is usual on your other machines is not news on this one. In a machine's first two weeks it asks once about each big upload place that only that machine uses (a backup, a sync, a transfer site): answer “This is normal for us” and it is that machine's own from then on."},
    {"id": "ransom_tripwire", "name": "Ransomware Tripwire", "icon": "lock", "needs": "sensor", "default": True,
     "what": "Stops encryption attacks while they are starting.",
     "does": "Watches for the signs that come first. Three of them cut the machine off at once, whatever else is true, and freeze it so the encryption stops: restore points or backups deleted AND Windows's own recovery switched off together (only ransomware does both), many files rewritten with an ending ransomware uses, and a decoy file rewritten. One of those commands by itself, a long row of services being stopped, or files changing at a speed no person works at, is a strong sign, not proof: administrators and clean-up tools do such things too, so a learning time and the Business Continuity Brake still weigh them. Ordinary housekeeping (deleting the oldest restore point, pruning old backups) is not flagged at all."},
    {"id": "honeytokens", "name": "Decoys (Honeytokens)", "icon": "spark", "needs": "sensor", "default": True,
     "what": "Bait files that no real person ever opens.",
     "does": "The watcher puts two believable, hidden decoys (a passwords file, a payroll list, with made-up contents) in each person's Documents folder. Nothing legitimate touches them, so one being rewritten, renamed or encrypted is a near-certain sign of ransomware or an automated agent working through the files, and one being deleted is a strong sign. Once Yado One has taken the report, the watcher sets the decoy again, so a machine you let back out is not cut off again for the same change, and a new one still counts. A decoy can never be taught as normal. Reading a decoy cannot be seen."},
    {"id": "persistence_watch", "name": "Persistence Watch", "icon": "rewind", "needs": "sensor", "default": True,
     "what": "Notices new things set to run by themselves.",
     "does": "What is set to start by itself when the watcher is installed is taken as the machine's starting point. New start-up entries, scheduled tasks and services that appear later are checked: ones that run from a download or temporary folder, have a random-looking name, or run a hidden script are flagged."},
    {"id": "lateral_brake", "name": "Lateral Movement Brake", "icon": "share", "needs": "host", "default": True,
     "what": "Stops one infected machine from reaching the others.",
     "does": "If one machine suddenly tries many other machines on Windows file sharing, remote desktop or remote management, or tries many ports on one machine, it is flagged, and cut off if that is new for it. A backup or monitoring server that does this every day is seen doing it during its learning time and only ever warned about. Between networks the firewall sees this by itself. Machines on the SAME network talk to each other without passing the firewall, so there it is the watcher inside the machine that sees it."},
    {"id": "quarantine", "name": "Instant Quarantine", "icon": "shield", "needs": "host", "default": True,
     "what": "Cuts a flagged machine off the network by itself.",
     "does": "A machine with a serious or well-corroborated problem is cut off at its own network port on this server: no Internet, no other machines, no servers, whatever address it gives itself. It keeps its screen and its disk, so nothing is lost and it can be examined. A pop-up warns the administrator, with the reasons and what to do. One strong sign that reaches the line by itself, or two real signs of different kinds together, is enough; small oddities never push a machine over the line, and one weak sign never is enough. What a machine was already doing when SmartSecurity arrived never cuts it off by surprise later: it stays a warning until you decide. If the firewall cannot apply a quarantine, the top of this page says so in red until it has."},
    {"id": "continuity_brake", "name": "Business Continuity Brake", "icon": "pause", "needs": "host", "default": True,
     "what": "Never lets a judgement call cut off a large part of the business at once.",
     "does": "Once a quarter of your machines (at least two) are cut off and waiting for your decision, the next ones are not cut off: they wait for your decision too, with a serious warning. However long that takes: the brake does not let another machine through because time passed, only when you have decided about the ones that are cut off. A mistake in a rule, a list that is wrong, or a Windows update that changes how every machine behaves can then never stop the whole business. Only the signs ransomware itself makes on a machine (see Ransomware Tripwire) are not held back."},
    {"id": "quiet_swap", "name": "Quiet Swap", "icon": "box", "needs": "host", "default": "ask", "choices": ["off", "ask", "auto"],
     "what": "Gives the person a clean machine so their work carries on.",
     "does": "When a machine is quarantined, a clean one (the last restore point from before the first sign was seen, or a fresh one from the role's template) takes its place. The person is told by e-mail only, and the infected one is kept sealed for IT Security. Off: nothing is swapped. Ask: the administrator presses one button. Automatic: it happens by itself, at most once a day for one machine; if the trouble comes back, the next swap goes back further and waits for you."},
    {"id": "herd_immunity", "name": "Herd Immunity", "icon": "user", "needs": "host", "default": True,
     "what": "One machine's bad day protects all the others.",
     "does": "The addresses a machine was quarantined over are looked for at once on every other machine and kept on a shared watch list for a week. A machine that has talked to one gets a warning, so that you look at the two together. It only ever warns: a match never cuts a machine off and never adds up to a cut-off, because one address is often shared by thousands of harmless sites, and because the machine that was quarantined may be lying. For the same reason an address your healthy machines deal with every day, a name server, or this server itself never goes on the list."},
    {"id": "horizon_watch", "name": "Horizon Watch", "icon": "eye", "needs": "host", "default": True,
     "what": "Reads ten security sources so you hear it first.",
     "does": "Every few hours Yado One reads the sources listed below, keeps the criminal-server addresses they publish, and writes the Horizon Brief: what is rising (infostealers, ransomware, AI-written malware, deepfake scams, new exploited weaknesses), why it matters here, and which guard covers it. A real burst (eight or more weaknesses newly confirmed as being exploited, or the Internet-wide threat level raised) puts Yado One on Heightened Watch for a day, which makes the guards a little more eager. A listed address is judged by which program talks to it: a program of its own talking to a criminal control server is cut off, even during its learning time. Through a browser, or seen from outside the machine only, it is a warning, because any web page can make a browser touch any address. A list can be wrong, so the Business Continuity Brake counts these too, and an address your business has dealt with for a long time is only ever a question."},
    {"id": "installer_aware", "name": "Installer-Aware", "icon": "download", "needs": "host", "default": True,
     "what": "Stays quiet while IT is legitimately installing things.",
     "does": "While Yado One is applying patches, or inside a maintenance window you set (for example: while installing the accounting program), the guards only warn and never cut a machine off. Signs only an attack makes, such as the ransomware tripwires, still act."},
]

SENSITIVITY = {
    "relaxed": {"label": "Relaxed", "text": "Only clear, serious signs act. Fewest interruptions.", "isolate_at": 90, "warn_at": 50, "need_corroboration": True},
    "balanced": {"label": "Balanced", "text": "Recommended. Serious or well-corroborated signs act; the rest are warnings.", "isolate_at": 70, "warn_at": 35, "need_corroboration": True},
    "strict": {"label": "Strict", "text": "Acts earlier: one real sign that reaches the line is enough, without a second one. Best where every machine holds money or personal data and somebody is at hand "
                                         "to let a machine back out. Some of those single signs can be caused from outside (a web page that makes a browser try an odd port, for one), so expect more "
                                         "machines to be cut off that were not infected. The Business Continuity Brake still keeps it to a quarter of them.", "isolate_at": 50, "warn_at": 20, "need_corroboration": False},
}
DEFAULT_SENSITIVITY = "balanced"

# The ten information sources Horizon Watch reads. All are public and free; every address is fixed here (nothing a person types is ever fetched).
#   kind: kev (CISA JSON), rss, nvd (NVD JSON API 2.0), iplist (text list of addresses), attack (MITRE STIX release info on GitHub)
#   every_h: hours between reads (the sources' own fair-use limits are far below this)
SOURCES = [
    {"id": "cisa_kev", "n": 1, "name": "CISA Known Exploited Vulnerabilities", "org": "US Cybersecurity & Infrastructure Security Agency", "kind": "kev", "every_h": 6,
     "urls": ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"],
     "gives": "Weaknesses that criminals are using right now. New entries raise the alert level.", "site": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
    {"id": "cisa_adv", "n": 2, "name": "CISA Cybersecurity Alerts and Advisories", "org": "US Cybersecurity & Infrastructure Security Agency", "kind": "rss", "every_h": 6,
     "urls": ["https://www.cisa.gov/cybersecurity-advisories/all.xml"], "gives": "Official warnings about active campaigns.", "site": "https://www.cisa.gov/news-events/cybersecurity-advisories"},
    {"id": "nvd", "n": 3, "name": "NIST National Vulnerability Database", "org": "US National Institute of Standards and Technology", "kind": "nvd", "every_h": 12,
     "urls": ["https://services.nvd.nist.gov/rest/json/cves/2.0"], "gives": "Newly published critical weaknesses, with scores.", "site": "https://nvd.nist.gov"},
    {"id": "abusech", "n": 4, "name": "abuse.ch Feodo Tracker (and URLhaus)", "org": "abuse.ch, Bern University of Applied Sciences", "kind": "iplist", "every_h": 1,
     "urls": ["https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"], "gives": "Addresses of live botnet control servers. A machine talking to one is flagged at once. (URLhaus needs a free key from abuse.ch; paste it below to add it.)", "site": "https://feodotracker.abuse.ch", "optional_key": True},
    {"id": "mitre", "n": 5, "name": "MITRE ATT&CK and ATLAS (AI threats)", "org": "MITRE", "kind": "attack", "every_h": 24,
     "urls": ["https://api.github.com/repos/mitre-attack/attack-stix-data/releases/latest", "https://api.github.com/repos/mitre-atlas/atlas-data/releases/latest"],
     "gives": "The shared catalog of attacker techniques, including attacks on and with AI. A new release means new techniques to cover.", "site": "https://attack.mitre.org"},
    {"id": "sans", "n": 6, "name": "SANS Internet Storm Center", "org": "SANS Technology Institute", "kind": "rss", "every_h": 3,
     "urls": ["https://isc.sans.edu/rssfeed.xml"], "gives": "Daily analyst diaries and the Internet-wide threat level.", "site": "https://isc.sans.edu"},
    {"id": "krebs", "n": 7, "name": "Krebs on Security", "org": "Brian Krebs", "kind": "rss", "every_h": 6,
     "urls": ["https://krebsonsecurity.com/feed/"], "gives": "Investigations into fraud, breaches and the criminals behind them.", "site": "https://krebsonsecurity.com"},
    {"id": "bleeping", "n": 8, "name": "BleepingComputer", "org": "Bleeping Computer LLC", "kind": "rss", "every_h": 3,
     "urls": ["https://www.bleepingcomputer.com/feed/"], "gives": "Fast news of ransomware, malware campaigns and exploited bugs.", "site": "https://www.bleepingcomputer.com"},
    {"id": "thn", "n": 9, "name": "The Hacker News", "org": "The Hacker News", "kind": "rss", "every_h": 3,
     "urls": ["https://feeds.feedburner.com/TheHackersNews"], "gives": "Daily threat reporting, including AI-enabled attacks.", "site": "https://thehackernews.com"},
    {"id": "microsoft", "n": 10, "name": "Microsoft Security Blog and MSRC", "org": "Microsoft", "kind": "rss", "every_h": 6,
     "urls": ["https://www.microsoft.com/en-us/security/blog/feed/", "https://msrc.microsoft.com/blog/feed"], "gives": "What is attacking Windows and Microsoft 365, straight from the maker.", "site": "https://www.microsoft.com/security/blog"},
]
SOURCE_HOSTS = {"www.cisa.gov", "raw.githubusercontent.com", "services.nvd.nist.gov", "feodotracker.abuse.ch", "urlhaus-api.abuse.ch", "api.github.com", "isc.sans.edu",
                "krebsonsecurity.com", "www.bleepingcomputer.com", "feeds.feedburner.com", "www.microsoft.com", "msrc.microsoft.com"}

# What is going on in the world, turned into what it means here. Each theme has words that spot it in headlines, a plain explanation, the guard that covers it, and the advice.
THEMES = [
    {"id": "ai_malware", "name": "AI-written and AI-driven attacks", "words": ["ai-powered", "ai-generated", "ai agent", "llm", "chatgpt", "generative ai", "deepfake", "voice clon", "prompt injection", "ai-assisted", "agentic", "malicious ai", "ai malware"],
     "why": "Criminals use AI to write malware that changes every time (so virus lists never match) and to run attacks without a person at the keyboard.",
     "guards": ["ai_guard", "boot_guard", "script_guard", "honeytokens", "egress_guard"], "advice": "Behaviour-based guards do not care how the code was written, only what it does. Keep Decoys on: an AI agent searching files trips them. Be wary of voice or video requests for money; confirm by calling back."},
    {"id": "ai_misuse", "name": "Attacks on your AI tools and data leaking to AI", "words": ["prompt injection", "jailbreak", "model poisoning", "shadow ai", "data leak", "copilot", "mcp server", "ai assistant", "ai agent hijack", "agent hijack", "tool poisoning", "training data"],
     "why": "AI assistants can be tricked by hidden instructions in documents and web pages, and staff may paste company data into AI services nobody approved.",
     "guards": ["ai_guard", "pattern_guard", "egress_guard"], "advice": "Decide which AI tools are allowed (AI Threat Guard setting). Anything else that talks to an AI service is flagged."},
    {"id": "ai_fraud", "name": "Deepfake and voice-clone fraud", "words": ["deepfake", "voice clone", "voice cloning", "synthetic voice", "fake video call", "ceo fraud", "impersonat"],
     "why": "A fake voice or video of a boss or supplier asks for money or a password. No program can detect this; people must.",
     "guards": ["ai_guard"], "advice": "Agree a rule: any request for money or access made by voice or video is confirmed by calling back on a number you already know."},
    {"id": "infostealer", "name": "Password and session stealers", "words": ["infostealer", "info-stealer", "stealer", "credential theft", "session cookie", "token theft", "lumma", "redline", "vidar", "browser credentials"],
     "why": "Stealers copy saved passwords and login sessions, then sell them within hours. MFA can be bypassed with a stolen session.",
     "guards": ["pattern_guard", "egress_guard", "honeytokens", "persistence_watch"], "advice": "The Behaviour Engine flags the upload. After any flag, change the person's passwords from a clean machine."},
    {"id": "ransomware", "name": "Ransomware", "words": ["ransomware", "encrypt", "ransom", "lockbit", "blackcat", "akira", "play ransomware", "extortion", "double extortion", "wiper"],
     "why": "Files are locked and data is stolen to force payment. It usually begins with deleted backups.",
     "guards": ["ransom_tripwire", "honeytokens", "lateral_brake"], "advice": "Keep VM Backups switched on and test a restore. The Ransomware Tripwire quarantines at the first sign."},
    {"id": "phishing", "name": "Phishing and fake sign-in pages", "words": ["phishing", "smishing", "vishing", "fake login", "adversary-in-the-middle", "aitm", "quishing", "business email compromise", "bec "],
     "why": "The most common way in: a person is tricked into running something or typing a password.",
     "guards": ["script_guard", "boot_guard", "egress_guard"], "advice": "Script Guard catches what a tricked click starts. Remind people to report odd messages."},
    {"id": "zero_day", "name": "Weaknesses being exploited right now", "words": ["zero-day", "0-day", "actively exploited", "exploited in the wild", "known exploited", "emergency patch", "out-of-band"],
     "why": "A weakness has no fix yet, or the fix is days old and attackers are already using it.",
     "guards": ["egress_guard", "lateral_brake", "persistence_watch"], "advice": "Open Security and Vulnerabilities and apply the patches Yado One has prepared. Behaviour guards cover the gap before patching."},
    {"id": "supply_chain", "name": "Poisoned software and updates", "words": ["supply chain", "supply-chain", "malicious package", "npm", "pypi", "trojanized", "backdoored", "compromised update", "malicious extension", "browser extension"],
     "why": "Normal-looking software or an update carries hidden code.",
     "guards": ["boot_guard", "egress_guard", "persistence_watch"], "advice": "Installer-Aware keeps installs quiet; Phone-Home Watch still sees what the new software connects to."},
    {"id": "remote_access", "name": "Remote access and VPN attacks", "words": ["rdp", "remote desktop", "vpn", "remote access trojan", "rat ", "anydesk", "screenconnect", "connectwise", "firewall vulnerability"],
     "why": "Attackers walk in through remote access tools and then spread inside.",
     "guards": ["lateral_brake", "egress_guard", "persistence_watch"], "advice": "Check the Firewall page: no remote-desktop port should face the Internet."},
    {"id": "lotl", "name": "Attacks that use Windows's own tools", "words": ["living off the land", "living-off-the-land", "powershell", "lolbin", "wmi", "mshta", "certutil", "fileless", "in-memory"],
     "why": "No virus file exists, so antivirus sees nothing. The tools are Windows's own.",
     "guards": ["script_guard", "boot_guard"], "advice": "This is exactly what Script Guard and Boot Guard are for."},
    {"id": "botnet", "name": "Botnets and command servers", "words": ["botnet", "c2 server", "command-and-control", "command and control", "loader", "qakbot", "emotet", "icedid", "dridex"],
     "why": "Infected machines check in with a criminal server, over and over.",
     "guards": ["egress_guard", "herd_immunity"], "advice": "Phone-Home Watch matches live lists of these servers every hour."},
]

INDICATOR_MAX = 20000

# AI services. A program that is not an approved AI tool talking to one of these is worth a look: malware now asks AI services what to do next, and data can leave through them.
AI_HOSTS = ("api.openai.com", "chatgpt.com", "chat.openai.com", "api.anthropic.com", "claude.ai", "generativelanguage.googleapis.com", "gemini.google.com", "api.mistral.ai", "api.cohere.com", "api.cohere.ai",
            "huggingface.co", "api-inference.huggingface.co", "api.together.xyz", "api.groq.com", "api.deepseek.com", "chat.deepseek.com", "openrouter.ai", "api.perplexity.ai", "api.x.ai", "replicate.com",
            "api.fireworks.ai", "openai.azure.com", "bedrock-runtime.", "aiplatform.googleapis.com")
AI_PROCS_OK = ("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "safari", "code.exe", "teams.exe", "ms-teams.exe", "msteams.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
               "olk.exe", "onenote.exe", "copilot.exe", "claude.exe", "chatgpt.exe", "cursor.exe")
AI_AGENT_WORDS = ("langchain", "autogpt", "auto-gpt", "open-interpreter", "openinterpreter", "crewai", "autogen", "babyagi", "ollama", "llama.cpp", "llama-server", "mcp-server", "mcp_server", "@modelcontextprotocol",
                  "claude-code", "codex", "aider", "browser-use", "playwright-mcp")
