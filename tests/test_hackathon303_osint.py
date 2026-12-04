"""Tests for Hackathon 303 OSINT Fingerprinting, Cluster Correlation, Dossier/Abuse Reports, and Takedown Verification."""

from pathlib import Path

from fastapi.testclient import TestClient

from patroli.clustering import build_clusters
from patroli.config import Settings
from patroli.models import Category, DetectionResult, DetectionSignal, ISPStatus, Verdict
from patroli.osint import OSINTProfile, extract_page_osint, is_shared_cdn_ip
from patroli.reporting import classify_takedown_outcome, generate_hackathon_reports
from patroli.storage import PatroliStorage
from patroli.web.app import create_app


def test_osint_tracker_payment_contact_and_theme_extraction() -> None:
    html = """
    <html>
      <head>
        <title>SLOT88 GACOR - NexusEngine</title>
        <meta name="google-site-verification" content="gscTokenAbc9988" />
        <link rel="stylesheet" href="https://cdn.slotassets.net/css/nx-container.css" />
        <script src="/assets/js/nexusengine-app.js"></script>
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-K9X88Z"></script>
        <script>
          gtag('config', 'G-SLOT8899AA');
          fbq('init', '123456789012345');
          ttq.load('TTPIXEL1234567890ABC');
        </script>
      </head>
      <body>
        <p>Deposit QRIS, DANA, OVO, GoPay, Bank BCA, BRI, Mandiri, Pulsa Telkomsel &amp; USDT TRC20!</p>
        <a href="https://wa.me/6281234567890?text=daftar">WA Admin</a>
        <a href="https://t.me/cs_slot88resmi">Telegram</a>
        <a href="https://direct.lc.chat/17554433/">Livechat</a>
        <a href="https://partner-slot.xyz/daftar?ref=bos88">Daftar</a>
      </body>
    </html>
    """
    profile = extract_page_osint("https://slot88gacor.xyz/", html)
    assert len(profile.html_sha256) == 64
    assert "gtm:GTM-K9X88Z" in profile.trackers
    assert "ga4:G-SLOT8899AA" in profile.trackers
    assert "fb_pixel:123456789012345" in profile.trackers
    assert "tiktok_pixel:TTPIXEL1234567890ABC" in profile.trackers
    assert "gsc:gscTokenAbc9988" in profile.trackers
    assert "aff:ref=bos88" in profile.ad_trails
    assert "QRIS" in profile.payment_rails
    assert "DANA" in profile.payment_rails
    assert "OVO" in profile.payment_rails
    assert "GoPay" in profile.payment_rails
    assert "BCA" in profile.payment_rails
    assert "Crypto_USDT" in profile.payment_rails
    assert "wa:6281234567890" in profile.public_contacts
    assert "tg:@cs_slot88resmi" in profile.public_contacts
    assert "livechat:17554433" in profile.public_contacts
    assert profile.theme_engine == "NexusEngine"
    assert profile.theme_hash is not None and len(profile.theme_hash) == 16


def test_cluster_correlation_and_cdn_ip_guard(tmp_path: Path) -> None:
    assert is_shared_cdn_ip("104.21.10.5") is True
    assert is_shared_cdn_ip("172.67.150.10") is True
    assert is_shared_cdn_ip("45.77.12.34") is False

    storage = PatroliStorage(tmp_path / "patroli.db")
    det = DetectionResult(
        verdict=Verdict.VERIFIED_ILLEGAL,
        category=Category.JUDOL,
        risk_score=92,
        confidence_groups=["content_judol", "dom_action"],
        signals=[DetectionSignal("content_judol", "judol_lexicon_match", 50, "slot gacor")],
    )

    # Site A & Site B share Meta Pixel + WhatsApp contact (even though Site B is on pages.dev!) -> MUST cluster together
    storage.upsert_finding(
        url="https://operator-a.xyz/",
        final_url="https://operator-a.xyz/",
        domain="operator-a.xyz",
        detection=det,
        isp_status=ISPStatus.ACTIVE_UNBLOCKED,
        isp_block_reason=None,
        redirect_chain=["https://operator-a.xyz/"],
        discovered_via="ct_log",
        resolved_ip="104.21.10.5",
        osint=OSINTProfile(
            html_sha256="a" * 64,
            trackers=["fb_pixel:998877665544332"],
            payment_rails=["QRIS", "DANA"],
            public_contacts=["wa:628111222333"],
            registrar="Namecheap, Inc.",
            registrar_abuse_email="abuse@namecheap.com",
            asn_org="Cloudflare",
            hosting_abuse_email="abuse@cloudflare.com",
        ),
    )
    storage.upsert_finding(
        url="https://promo-a88.pages.dev/",
        final_url="https://promo-a88.pages.dev/",
        domain="promo-a88.pages.dev",
        detection=det,
        isp_status=ISPStatus.ACTIVE_UNBLOCKED,
        isp_block_reason=None,
        redirect_chain=["https://promo-a88.pages.dev/"],
        discovered_via="ct_log",
        resolved_ip="104.21.10.5",
        osint=OSINTProfile(
            html_sha256="b" * 64,
            trackers=["fb_pixel:998877665544332"],
            payment_rails=["QRIS", "OVO"],
            public_contacts=["wa:628111222333"],
            registrar="Cloudflare, Inc.",
            registrar_abuse_email="abuse@cloudflare.com",
        ),
    )

    # Site C shares ONLY the Cloudflare proxy IP (104.21.10.5) and NOTHING else -> MUST stay in a SEPARATE cluster!
    storage.upsert_finding(
        url="https://unrelated-slot99.site/",
        final_url="https://unrelated-slot99.site/",
        domain="unrelated-slot99.site",
        detection=det,
        isp_status=ISPStatus.ACTIVE_UNBLOCKED,
        isp_block_reason=None,
        redirect_chain=["https://unrelated-slot99.site/"],
        discovered_via="ct_log",
        resolved_ip="104.21.10.5",
        osint=OSINTProfile(
            html_sha256="c" * 64,
            trackers=["gtm:GTM-OTHER99"],
            payment_rails=["BCA"],
            public_contacts=["tg:@other_admin"],
            registrar="Porkbun LLC",
            registrar_abuse_email="abuse@porkbun.com",
        ),
    )

    res = build_clusters(storage)
    assert res["clusters_total"] == 2
    assert res["multi_domain_clusters"] == 1
    top = res["top_clusters"][0]
    assert top["cluster_id"] == "CLU-0001"
    assert top["domain_count"] == 2
    assert set(top["sample_domains"]) == {"operator-a.xyz", "promo-a88.pages.dev"}
    assert any("fb_pixel:998877665544332" in p for p in top["shared_pivots"])

    # Generate full Hackathon 303 Dossiers & Abuse Reports
    out_dir = tmp_path / "reports"
    rep = generate_hackathon_reports(storage, out_dir, rebuild_clusters=False)
    assert rep["clusters_reported"] == 2
    assert rep["multi_domain_clusters"] == 1
    assert (out_dir / "SUMMARY_REPORT.md").exists()
    assert (out_dir / "index.html").exists()
    assert (out_dir / "dossiers" / "CLU-0001_dossier.md").exists()
    assert (out_dir / "dossiers" / "CLU-0001_dossier.json").exists()
    assert (out_dir / "abuse_reports" / "komdigi_aduankonten_report.csv").exists()
    reg_md = (out_dir / "abuse_reports" / "registrar_abuse_reports.md").read_text(encoding="utf-8")
    assert "abuse@namecheap.com" in reg_md
    assert "abuse@porkbun.com" in reg_md
    storage.close()


def test_takedown_outcome_classification() -> None:
    st, td, _ = classify_takedown_outcome(
        previous_isp_status="ACTIVE_UNBLOCKED",
        current_isp_status=ISPStatus.DNS_ERROR,
        http_status=0,
        http_error="no_dns_records",
        title="",
        html="",
    )
    assert st == "TAKEDOWN_DNS_NXDOMAIN" and td is True

    st, td, _ = classify_takedown_outcome(
        previous_isp_status="ACTIVE_UNBLOCKED",
        current_isp_status=ISPStatus.BLOCKED_BY_ISP,
        http_status=200,
        http_error=None,
        title="Internet Positif",
        html="",
    )
    assert st == "TAKEDOWN_ISP_BLOCKED" and td is True

    st, td, _ = classify_takedown_outcome(
        previous_isp_status="ACTIVE_UNBLOCKED",
        current_isp_status=ISPStatus.ACTIVE_UNBLOCKED,
        http_status=451,
        http_error=None,
        title="Account Suspended",
        html="This site has been suspended due to abuse",
    )
    assert st == "TAKEDOWN_SUSPENDED" and td is True

    st, td, _ = classify_takedown_outcome(
        previous_isp_status="ACTIVE_UNBLOCKED",
        current_isp_status=ISPStatus.ACTIVE_UNBLOCKED,
        http_status=200,
        http_error=None,
        title="Slot Gacor",
        html="<h1>Active</h1>",
    )
    assert st == "STILL_ACTIVE" and td is False


def test_clusters_and_reports_api(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path, ct_enabled=False)
    app = create_app(settings, auto_start_engine=False)
    with TestClient(app) as client:
        r1 = client.post("/api/clusters/rebuild")
        assert r1.status_code == 200
        r2 = client.get("/api/clusters")
        assert r2.status_code == 200
        r3 = client.post("/api/reports/generate")
        assert r3.status_code == 200
        assert Path(r3.json()["index_html"]).exists()
        r4 = client.get("/api/takedowns")
        assert r4.status_code == 200
