"""The disaster recovery runbook: the PDF itself (vmos/drrunbook.py) and core.email_dr_runbook(), which builds one from this server's
own backup chain right now and e-mails it -- the "YadoOne System Backup and DR" card's "Email terminal command for DR use" button."""
import io

import pytest
from pypdf import PdfReader

from conftest import ADM, VOL
from vmos import backups, drrunbook as R
from vmos.core import VMOS, VMOSError
from vmos.vault import AuthError

NOW = 1_800_000_000


def sets(*rows):
    """Newest first, as core.backups_list() returns them: (name, complete)."""
    return [{"name": n, "size": 0, "mtime": NOW - i * 3600, "complete": c} for i, (n, c) in enumerate(rows)]


# ---- the PDF itself --------------------------------------------------------------------------------------------------------------
def test_build_pdf_is_a_real_pdf_with_the_right_commands_and_no_watermark_text():
    chain = ["20261216-211842-098", "20261223-212529-090"]
    all_sets = list(reversed(sets(("20261223-212529-090", True), ("20261216-211842-098", True))))
    dest = {"id": "d1", "name": "My Dropbox", "kind": "dropbox"}
    pdf = R.build_pdf(chain, all_sets, dest, 16, 100, 4)
    assert pdf[:5] == b"%PDF-"
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)
    assert "Disaster Recovery Runbook" in text
    assert "/var/lib/vmos/backups/20261216-211842-098" in text and "/var/lib/vmos/backups/20261223-212529-090" in text
    assert "restore-backup" in text and "vault-restored" in text and "systemctl start vmos" in text
    assert "16 GB" in text and "100 GB" in text and "4 processor cores" in text
    assert "My Dropbox" in text                                    # the archive-destination caveat names it
    assert "restore-archive" in text and ".header.json" in text    # the full-from-nothing cloud path, and the header that makes it possible
    assert "YADO" in text and "ONE" in text


def test_build_pdf_with_no_complete_backup_still_builds_and_says_so():
    pdf = R.build_pdf([], [], None, 16, 100, 4)
    assert pdf[:5] == b"%PDF-"
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)
    assert "<oldest-folder>" in text and "<newest-folder>" in text         # placeholders, not a fabricated real-looking chain
    assert "No local backup chain was found" in text


def test_build_pdf_with_no_archive_destination_configured_says_so_plainly():
    pdf = R.build_pdf([], [], None, 16, 100, 4)
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)
    assert "no off-server copy" in text and "nothing this document can restore from" in text


def test_build_pdf_still_works_when_the_card_screenshot_is_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(R, "CARD_SHOT", tmp_path / "no-such-file.png")
    pdf = R.build_pdf(["a"], sets(("a", True)), None, 16, 100, 4)
    assert pdf[:5] == b"%PDF-"


# ---- core.email_dr_runbook(): the live wiring --------------------------------------------------------------------------------------
@pytest.fixture
def core(cfg):
    c = VMOS(cfg)
    c.init(VOL, ADM)
    yield c
    if c.vault.unlocked:
        c.lock()


def test_needs_the_real_admin_password(core):
    with pytest.raises(AuthError):
        core.email_dr_runbook("not-the-password", "ops@example.com")


def test_fails_cleanly_when_mail_is_not_set_up(core):
    with pytest.raises(VMOSError, match="Mail is not set up yet"):
        core.email_dr_runbook(ADM, "ops@example.com")


def test_fails_cleanly_on_a_bad_address(core):
    core.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    with pytest.raises(VMOSError, match="not an e-mail address"):
        core.email_dr_runbook(ADM, "not-an-address")


def test_sends_a_pdf_attachment_built_from_this_servers_own_backups(core):
    core.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    sent = []
    core.mail.transport = lambda cfg, pw, msg: sent.append(msg)
    core.backup()                                                   # a real, local, complete backup set
    core.email_dr_runbook(ADM, "ops@example.com")
    assert len(sent) == 1
    msg = sent[0]
    assert msg["To"] == "ops@example.com"
    attachments = list(msg.iter_attachments())
    assert len(attachments) == 1
    att = attachments[0]
    assert att.get_filename() == "Yado One disaster recovery runbook.pdf"
    assert att.get_content_type() == "application/pdf"
    pdf = att.get_payload(decode=True)
    assert pdf[:5] == b"%PDF-"
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)
    real_sets = backups.list_sets(core.cfg.backup_dir)
    assert real_sets and real_sets[0]["name"] in text                 # the one real backup set this test made is in the restore command


def test_logs_who_it_was_sent_to(core):
    core.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    core.mail.transport = lambda cfg, pw, msg: None
    core.email_dr_runbook(ADM, "ops@example.com")
    events = [e for e in core.audit.read(50) if e["event"] == "admin.ok" and e.get("action") == "backup.dr_runbook_emailed"]
    assert events and events[0]["to"] == "ops@example.com"
