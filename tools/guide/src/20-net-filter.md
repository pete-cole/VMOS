title: Share & network: Web filtering
group: Share & network
lead: Block whole categories of websites (adult, malware, gambling and more) for chosen machines, roles or zones.

![Web filtering](shot:40-filter)

A machine asks for a website by name before it connects. For a machine under a profile, Yado One answers blocked names with a dead address, so the page never loads.

!!! warning "What it cannot do"
    It checks names only. It cannot see inside encrypted pages, block one page of a site, or stop someone who uses a VPN, a proxy site or a web address made of numbers. A browser's own "secure DNS" setting can also get round it: lock that setting inside the machine if it matters.

## Make a profile

A **profile** says which categories to block and for whom. Up to four profiles are supported. Each machine uses the most specific profile that fits it: its own, else its role's, its zone's, or the one for everyone.

1. Press **New profile**.
2. Type a **Name**, for example *Student machines*.
3. Under **Applies to**, pick who: a machine, a role, a zone or everyone, and press the add button. You can add several.
4. Under **Block these categories**, tick the categories. The total number of names and the memory it needs is shown.
5. Optionally fill **Always allow these websites** and **Always block these websites**, one per line. Each includes everything under the name. *Allow* beats the categories.
6. Optionally tick **Turn on safe search** (Google, YouTube, Bing and DuckDuckGo show filtered results) and leave **Make machines use this filter** ticked: it sends every name lookup to the filter even if a machine uses its own name server, and blocks encrypted DNS.
7. Under **When**, keep *Always* or choose a schedule. Outside the schedule the profile does nothing.
8. Press **Create profile** and type the admin password.

## Download the lists

The categories come from the free public lists of The Block List Project. Yado One downloads the ones your profiles use and refreshes them every week.

1. After making a profile press **Download all** if the page says some lists are not downloaded yet. A progress count shows ("Downloading 3 of 9").
2. If a list cannot be downloaded the old copy stays in use, and the page says which list failed.

!!! note "Lists block exact names"
    A list blocks the names it contains, as published. The check below tells you exactly why a name is or is not blocked.

## Check a website

1. In the **Check** box, type a website, for example `example.com`.
2. Press **Check**. It says for each profile whether the name would be blocked or allowed, and which list or rule decided.

## Change or remove

**Edit** changes a profile. **Remove** asks first; its machines can open any website again.
