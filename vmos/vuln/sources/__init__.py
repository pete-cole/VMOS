"""The public sources the daily check reads, and what each is for (shown on the Sources tab)."""
from . import askwoody, epss, kev, msrc, mshealth, nvd, osv

INFO = {
    "osv": {"label": "OSV.dev (Ubuntu, Debian)", "about": "Fix versions for Linux packages, published by the distributions themselves.", "url": "https://osv.dev", "covers": "Ubuntu and Debian packages"},
    "msrc": {"label": "Microsoft Security Update Guide", "about": "Every Windows and .NET security fix, with the build that contains it.", "url": "https://msrc.microsoft.com/update-guide", "covers": "Windows, IIS, .NET"},
    "nvd": {"label": "NIST National Vulnerability Database", "about": "The reference list of CVEs, with the affected versions of ordinary software.", "url": "https://nvd.nist.gov", "covers": "Programs installed on Windows"},
    "kev": {"label": "CISA Known Exploited Vulnerabilities", "about": "Vulnerabilities attackers are using right now. These are put first.", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "covers": "A flag on any CVE"},
    "mshealth": {"label": "Microsoft Windows release health", "about": "The problems Microsoft itself says its Windows updates have. A flagged update is marked Problem KB.", "url": "https://learn.microsoft.com/en-us/windows/release-health/", "covers": "Windows updates with a known problem"},
    "askwoody": {"label": "AskWoody patch lists", "about": "Problems with each month's Windows updates, as reported in AskWoody's patch lists. Read as best it can; the quoted sentence links to the article.", "url": "https://www.askwoody.com/", "covers": "Windows updates with a reported problem"},
    "epss": {"label": "FIRST EPSS", "about": "The chance a vulnerability will be exploited soon. Used to rank what to fix first.", "url": "https://www.first.org/epss", "covers": "A score on any CVE"},
}
ORDER = ["kev", "osv", "msrc", "nvd", "epss", "mshealth", "askwoody"]
ADVICE_ONLY = {"epss", "mshealth", "askwoody"}                 # sources whose absence does not mean the vulnerability data is out of date
