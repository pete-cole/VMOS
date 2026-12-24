"""Turns "Restore from a backup (terminal, advanced)" into something that still works when Yado One itself cannot be reached -- a PDF,
emailed, that someone can follow on a phone or another computer to rebuild this server from nothing and bring the restored copy back up.
Built with reportlab, in the same dark, Yado One-branded page as pentestreport.py (whose colour palette and page margins this module
reuses, rather than redefining them, so the two reports read as the same product); _chrome() and _styles() below are this module's own
near-copies of that file's, with a different footer label and without anything scorecard/security-specific.

The restore commands are built from the server's OWN backup sets at the moment the PDF is generated (build_pdf()'s `chain` argument,
computed the same way the modal's own JS works out which sets to use -- see core.restore_chain()), not a generic example: the document
is accurate for right now, and says so, because a backup taken after this PDF was generated is not in the chain it describes.

One screenshot ships as a static asset (vmos/static/img/dr/backup-card.png) -- taken once, offline, from a demo copy of this page with
the same approach tools/stage.py already uses for its own pictures (a real render, made-up data), never from a live admin's own screen
-- so the reader recognises the page these numbers normally come from. Nothing here talks to the network; it only turns numbers and
strings it is handed into a document."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.platypus import Image, KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer

from .pentestreport import BG, LINE, TEXT, MUTED, ORANGE, LOGO_PATH, MARGIN, TOP_MARGIN, BOTTOM_MARGIN, _styles

CARD_SHOT = Path(__file__).resolve().parent / "static" / "img" / "dr" / "backup-card.png"


def _chrome(canvas, doc, generated):
    """The same dark background, brand-orange top edge and Yado One mark as pentestreport.py's _chrome(), with a footer label and
    page title that fit a runbook rather than a security report."""
    c, w, h = canvas, LETTER[0], LETTER[1]
    c.saveState()
    c.setFillColor(BG)
    c.rect(0, 0, w, h, fill=1, stroke=0)
    c.setFillColor(ORANGE)
    c.rect(0, h - 4, w, 4, fill=1, stroke=0)
    x = MARGIN
    if LOGO_PATH.exists():
        try:
            c.drawImage(str(LOGO_PATH), x, h - 0.62 * inch, width=0.3 * inch, height=0.3 * inch, mask="auto")
            x += 0.42 * inch
        except Exception:
            pass
    c.setFont("Helvetica-Bold", 11)
    c.setFillColor(TEXT)
    c.drawString(x, h - 0.5 * inch, "YADO")
    c.setFillColor(ORANGE)
    c.drawString(x + stringWidth("YADO ", "Helvetica-Bold", 11), h - 0.5 * inch, "ONE")
    c.setFont("Helvetica", 7.5)
    c.setFillColor(MUTED)
    c.drawRightString(w - MARGIN, h - 0.5 * inch, "DISASTER RECOVERY RUNBOOK")
    c.setStrokeColor(LINE)
    c.setLineWidth(0.5)
    c.line(MARGIN, 0.68 * inch, w - MARGIN, 0.68 * inch)
    c.setFont("Helvetica", 7.5)
    c.setFillColor(MUTED)
    c.drawString(MARGIN, 0.5 * inch, f"Generated {generated}")
    c.drawRightString(w - MARGIN, 0.5 * inch, f"Page {doc.page}")
    c.restoreState()


def _runbook_styles():
    """pentestreport._styles()'s named styles, unchanged (same look), plus a couple this document needs that a security report
    never did: a numbered step heading, and a right-sized spot for the backup-card screenshot."""
    s = _styles()
    s.add(ParagraphStyle("YStep", parent=s["YHeading"], spaceBefore=16))
    return s


def _step(num, title, body_lines, styles, code=None):
    """One numbered step: a heading, one or more plain-English paragraphs, and an optional exact command block underneath --
    kept together so a step is never split across a page break with its command stranded on the next page."""
    block = [Paragraph(f"Step {num} \u2014 {title}", styles["YStep"])]
    for line in body_lines:
        block.append(Paragraph(line, styles["YBody"]))
    if code:
        block += [Spacer(1, 4), Preformatted(code, styles["YMono"])]
    return KeepTogether(block)


def build_pdf(chain: list[str], sets: list[dict], archive_dest: dict | None, mem_gb: int, disk_gb: int, cores: int,
              repo_url: str = "https://github.com/pete-cole/VMOS.git") -> bytes:
    """A complete, dark-themed, portrait PDF (as bytes) walking someone from a bare Ubuntu machine to a restored, running Yado One.

    chain: the oldest-to-newest backup-set folder names to pass to `vmos restore-backup`, exactly as the Developers page's own
           terminal-restore modal would show right now (see core.restore_chain()) -- empty if there is no complete local backup yet.
    sets: core.backups_list()'s own shape (newest first) -- used only to describe what is covered, not to recompute the chain.
    archive_dest: {"name": ..., "kind": ...} if an Archive Backups destination is configured, else None.
    mem_gb, disk_gb, cores: the sizing to recommend for the new machine (generous, rounded numbers -- see core.py's own comment for
           how these are chosen).
    """
    styles = _runbook_styles()
    generated_dt = datetime.now(tz=timezone.utc)
    generated = generated_dt.strftime("%Y-%m-%d %H:%M UTC")

    story = [Paragraph("Disaster Recovery Runbook", styles["YTitle"]),
             Paragraph("Rebuilding and restoring this Yado One server", styles["YSubtitle"]),
             Paragraph(f"Generated {generated}", styles["YMeta"]), Spacer(1, 14),
             Paragraph("Before you start", styles["YHeading"]),
             Paragraph("Nothing in this document is urgent enough to rush. Read a step fully before typing anything, and take "
                       "breaks whenever you want them -- every command below is safe to pause between, and your current server "
                       "(if any part of it still runs) is never changed until the very last step.", styles["YCallout"]),
             Spacer(1, 4)]

    if CARD_SHOT.exists():
        try:
            im = Image(str(CARD_SHOT))
            scale = min(6.4 * inch / im.imageWidth, 1.0)
            im.drawWidth, im.drawHeight = im.imageWidth * scale, im.imageHeight * scale
            im.hAlign = "LEFT"
            story += [Paragraph("For reference, this is the card these commands normally come from (Backup and Disaster Recovery "
                                 "page, on a server you can still sign in to):", styles["YMuted"]), Spacer(1, 4), im, Spacer(1, 10)]
        except Exception:
            pass

    story.append(Paragraph("What you'll need", styles["YHeading"]))
    story += [Paragraph(f"\u2022 A new computer or virtual machine running Ubuntu 24.04 or Debian 12, with at least "
                         f"<b>{cores} processor cores</b>, <b>{mem_gb} GB of memory</b>, and <b>{disk_gb} GB of free disk space</b>. "
                         f"That's comfortably above what Yado One itself asks for, with headroom for the machines you'll run once "
                         f"it's back up \u2014 a bit more than you need costs little and leaves no surprises later.", styles["YBody"]),
              Paragraph("\u2022 That machine connected to the internet (to install packages) and, ideally, on the same network "
                        "your other computers use.", styles["YBody"]),
              Paragraph("\u2022 Your Yado One volume password and admin password \u2014 the same ones you've always used. This "
                        "document never contains them, and nothing below changes them.", styles["YBody"]),
              Paragraph("\u2022 Your backup data itself. See Step 2 below \u2014 which copy you have changes what that step looks "
                        "like, so it's worth reading before you begin.", styles["YBody"]), Spacer(1, 10)]

    install_cmd = ("sudo apt-get update && sudo apt-get install -y git\n"
                   f"git clone {repo_url}\n"
                   "cd VMOS\n"
                   "sudo ./deploy/install.sh --lan")
    story.append(_step(1, "Set up the new machine", [
        "On the new Ubuntu machine, open a terminal and run the following, one block, in order. This installs Yado One itself; "
        "it does not yet touch any backup.", ], styles, code=install_cmd))
    story.append(Spacer(1, 10))
    story.append(Paragraph("The install finishes with a message about a one-time setup code. <b>Don't open that page yet</b> \u2014 "
                            "go straight to Step 2 below first, so you restore into a server that has never been set up fresh.",
                            styles["YCallout"]))
    story.append(Spacer(1, 10))

    cov = ""
    if chain:
        newest = next((b for b in sets if b["name"] == chain[-1]), None)
        oldest = next((b for b in sets if b["name"] == chain[0]), None)
        cov = (f" As of when this was generated, that covers {len(chain)} backup point(s) on this server, from "
               f"{datetime.fromtimestamp(oldest['mtime'], tz=timezone.utc).strftime('%Y-%m-%d') if oldest else '?'} to "
               f"{datetime.fromtimestamp(newest['mtime'], tz=timezone.utc).strftime('%Y-%m-%d') if newest else '?'}.")
    step2_lines = [
        "The restore needs every weekly backup folder this server has made, from the very first one, with none missing in the "
        "middle \u2014 they form a chain, each one built on the last." + cov,
        "<b>If this server's disk still exists</b> (the computer died, but the drive or its cloud snapshot survived), that's the "
        "simplest path: attach or mount that old disk and copy its entire backup folder over. On the new machine, that folder "
        f"needs to end up at <font face=\"Courier\">/var/lib/vmos/backups/</font>, with every one of these names kept exactly as "
        f"they are: {', '.join(chain) if chain else '(see the old server for the folder names)'}",
        "<b>If you (or whoever manages this server) separately keep your own off-site copy</b> of that same backup folder \u2014 on "
        "a USB drive, another computer, your own cloud sync \u2014 copy it over the same way, to the same place."]
    if archive_dest:
        step2_lines.append(
            f"<b>If you have none of the folders above, use the Archive System Backups copy on \u201c{archive_dest['name']}\u201d.</b> This "
            f"is the full-from-nothing path, and it needs two files that sit next to each other there: the newest archive, named "
            f"<font face=\"Courier\">YadoOne Backup_&lt;date&gt;.yobk</font>, and its companion <font face=\"Courier\">...yobk.header.json</font>. "
            f"Download <b>both</b> onto the new machine (from the Dropbox app or web, or with rclone) \u2014 the header is what lets the archive "
            f"be opened with your volume password alone, so without it the archive cannot be restored. Then follow Step 3's <b>archive</b> path "
            f"instead of the folders path. (The machine disks themselves are covered separately by Backup History, not by this archive.)")
    else:
        step2_lines.append(
            "There's no off-server copy of the backup folder configured for this server beyond what's on its own disk. If that "
            "disk is genuinely gone, there's nothing this document can restore from \u2014 which is worth fixing once you're back "
            "up, by keeping a copy of the weekly backup folder itself somewhere separate from this server.")
    story.append(_step(2, "Get your backup onto the new machine", step2_lines, styles))
    story.append(Spacer(1, 10))

    if chain:
        sets_args = " \\\n    ".join(f"/var/lib/vmos/backups/{name}" for name in chain)
        restore_cmd = ("sudo systemctl stop vmos\n"
                       f"sudo -u vmos /opt/vmos/venv/bin/python -m vmos restore-backup \\\n    {sets_args} \\\n"
                       "    --into /var/lib/vmos/vault-restored\n"
                       "sudo mv /var/lib/vmos/vault /var/lib/vmos/vault-old && sudo mv /var/lib/vmos/vault-restored /var/lib/vmos/vault\n"
                       "sudo systemctl start vmos")
    else:
        restore_cmd = ("sudo systemctl stop vmos\n"
                       "sudo -u vmos /opt/vmos/venv/bin/python -m vmos restore-backup \\\n"
                       "    /var/lib/vmos/backups/<oldest-folder> ... /var/lib/vmos/backups/<newest-folder> \\\n"
                       "    --into /var/lib/vmos/vault-restored\n"
                       "sudo mv /var/lib/vmos/vault /var/lib/vmos/vault-old && sudo mv /var/lib/vmos/vault-restored /var/lib/vmos/vault\n"
                       "sudo systemctl start vmos")
    story.append(_step(3, "Restore and start Yado One", [
        "With the backup folders in place from Step 2, run this one block. Partway through, the terminal will print "
        "<font face=\"Courier\">Volume password:</font> and wait \u2014 type your volume password and press Enter; it will not "
        "show on screen as you type, which is normal." + ("" if chain else " (No local backup chain was found when this document "
        "was generated -- replace the placeholders below with your own folder names, oldest first.)"),
        "Your previous vault is kept, untouched, at <font face=\"Courier\">/var/lib/vmos/vault-old</font> \u2014 nothing is thrown "
        "away by this step."], styles, code=restore_cmd))
    story.append(Spacer(1, 10))

    if archive_dest:
        archive_cmd = ("sudo systemctl stop vmos\n"
                       "sudo -u vmos /opt/vmos/venv/bin/python -m vmos restore-archive \\\n"
                       "    \"/path/to/YadoOne Backup_<date>.yobk\" \\\n"
                       "    --header \"/path/to/YadoOne Backup_<date>.yobk.header.json\" \\\n"
                       "    --into /var/lib/vmos/vault-restored\n"
                       "sudo mv /var/lib/vmos/vault /var/lib/vmos/vault-old && sudo mv /var/lib/vmos/vault-restored /var/lib/vmos/vault\n"
                       "sudo systemctl start vmos")
        story.append(Paragraph("<b>Archive path</b> \u2014 use this instead if you restored from the Archive System Backups copy (the two "
                               "files you downloaded in Step 2), rather than backup folders. Point both paths at where you downloaded them; "
                               "the volume-password prompt works exactly the same.", styles["YCallout"]))
        story.append(Spacer(1, 6))
        story.append(_step(3, "Restore and start Yado One \u2014 from the archive", [
            "Run this one block instead of the one above. The two files must be the matching pair (same date): the archive cannot be opened "
            "without its header. Your previous vault, if any, is still kept untouched at "
            "<font face=\"Courier\">/var/lib/vmos/vault-old</font>."], styles, code=archive_cmd))
        story.append(Spacer(1, 10))

    story.append(_step(4, "Sign back in", [
        "Open this machine's address in a browser and sign in with your usual admin password, exactly as before \u2014 nothing "
        "about your sign-in changes. Take a moment to look over your machines, roles and settings.",
        "Once you're satisfied everything is back the way it was, you can remove the old copy with "
        "<font face=\"Courier\">sudo rm -rf /var/lib/vmos/vault-old</font> \u2014 there's no rush to do this."], styles))

    story += [Spacer(1, 14), Paragraph(
        "This document reflects the backup sets on this server as of the moment it was generated above. If new backups are made "
        "afterward, the folder names in Step 3 won't include them \u2014 ask for a fresh copy of this document from the Backup and "
        "Disaster Recovery page (or, if that's not reachable, email it to yourself again from there before you need it) rather "
        "than relying on an older one.", styles["YMuted"])]

    buf = io.BytesIO()
    chrome = lambda c, d: _chrome(c, d, generated)
    SimpleDocTemplate(buf, pagesize=LETTER, title="Yado One disaster recovery runbook", leftMargin=MARGIN, rightMargin=MARGIN,
                       topMargin=TOP_MARGIN, bottomMargin=BOTTOM_MARGIN).build(story, onFirstPage=chrome, onLaterPages=chrome)
    return buf.getvalue()
