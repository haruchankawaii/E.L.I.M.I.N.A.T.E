"""Tests for Strict Multi-Signal Detection Engine and CT Log domain pre-filter."""

from patroli.detector import StrictDetector, prefilter_domain_for_ct
from patroli.models import Category, Verdict


def test_ct_prefilter_patterns() -> None:
    assert prefilter_domain_for_ct("slotgacor88.xyz").should_crawl is True
    assert prefilter_domain_for_ct("brimo-tarif-verif.site").should_crawl is True
    assert prefilter_domain_for_ct("portal.pemkab.go.id").is_gov_target is True

    # False-positive guards in prefilter
    assert prefilter_domain_for_ct("bca.co.id").should_crawl is False
    assert prefilter_domain_for_ct("bri.co.id").should_crawl is False
    assert prefilter_domain_for_ct("detik.com").should_crawl is False
    assert prefilter_domain_for_ct("bridge-engineering.com").should_crawl is False
    assert prefilter_domain_for_ct("grist-sandbox.beta.numerique.gouv.fr").should_crawl is False
    assert prefilter_domain_for_ct("better-living-health.com").should_crawl is False
    assert prefilter_domain_for_ct("alphabet-studio.org").should_crawl is False
    assert prefilter_domain_for_ct("bet88indo.xyz").should_crawl is True
    assert prefilter_domain_for_ct("raja-slot-77.pages.dev").should_crawl is True
    assert prefilter_domain_for_ct("brimo-tarif-baru.vercel.app").should_crawl is True
    assert prefilter_domain_for_ct("my-portfolio-app.pages.dev").should_crawl is False


def test_active_judol_site_verified_illegal() -> None:
    detector = StrictDetector()
    html = """
    <html>
      <head>
        <title>RAJA88 - Situs Slot Gacor Hari Ini Maxwin RTP Live</title>
        <meta name="description" content="Daftar agen judi online slot gacor deposit pulsa tanpa potongan dan bonus new member 100%." />
      </head>
      <body>
        <h1>Situs Slot Gacor Pragmatic Play &amp; PG Soft Anti Rungkad</h1>
        <p>Minimal deposit 10rb via DANA QRIS, withdraw cepat 24 jam. Bocoran RTP slot gacor hari ini.</p>
        <a href="/daftar">Daftar Sekarang</a>
        <a href="/login">Login</a>
        <a href="/deposit">Deposit</a>
        <a href="https://direct.lc.chat/12345">Livechat 24 Jam</a>
      </body>
    </html>
    """
    res = detector.analyze(
        url="https://rajaslotgacor88.xyz/",
        final_url="https://rajaslotgacor88.xyz/",
        html=html,
    )
    assert res.verdict == Verdict.VERIFIED_ILLEGAL
    assert res.category == Category.JUDOL
    assert res.risk_score >= 70
    assert len(res.confidence_groups) >= 2


def test_gov_id_sisipan_judol_amp_hijack_and_cloaking() -> None:
    detector = StrictDetector()
    desktop_html = """
    <html>
      <head>
        <title>Dinas Kesehatan Kabupaten Contoh</title>
        <link rel="amphtml" href="https://amp-slotgacor99.xyz/dinkes/" />
      </head>
      <body><h1>Profil Dinas Kesehatan</h1><p>Layanan masyarakat resmi daerah.</p></body>
    </html>
    """
    mobile_html = """
    <html>
      <head><title>SLOT GACOR MAXWIN HARI INI - TOGEL ONLINE</title></head>
      <body>
        <h1>Situs Slot Gacor Maxwin RTP Live Pragmatic Play PG Soft</h1>
        <p>Daftar slot deposit pulsa tanpa potongan, bandar togel hongkong singapore, withdraw cepat.</p>
        <a href="https://heylink.me/slotgacor99">Daftar</a>
        <a href="https://heylink.me/slotgacor99">Login</a>
      </body>
    </html>
    """
    res = detector.analyze(
        url="https://dinkes.contohkab.go.id/layanan/",
        final_url="https://dinkes.contohkab.go.id/layanan/",
        html=desktop_html,
        alt_html=mobile_html,
        alt_title="SLOT GACOR MAXWIN HARI INI - TOGEL ONLINE",
        alt_final_url="https://amp-slotgacor99.xyz/dinkes/",
    )
    assert res.verdict == Verdict.VERIFIED_ILLEGAL
    assert res.category == Category.SISIPAN_JUDOL
    assert res.cloaking_detected is True
    assert "hijack" in res.confidence_groups
    assert "cloaking" in res.confidence_groups


def test_indonesian_bank_phishing_verified_illegal() -> None:
    detector = StrictDetector()
    html = """
    <html>
      <head><title>Formulir Perubahan Tarif Transaksi Bank BRI BRImo</title></head>
      <body>
        <h1>Konfirmasi Tarif Transaksi Baru BRImo</h1>
        <p>Segera lakukan pembaruan data nasabah agar rekening anda tidak terblokir. Masukkan user id brimo, pin brimo, dan kode otp.</p>
        <form action="/submit.php" method="post">
          <input type="text" name="userid_brimo" placeholder="User ID BRImo" />
          <input type="password" name="pin_atm" placeholder="Masukkan PIN ATM" />
          <input type="text" name="kode_otp" placeholder="Kode OTP" />
          <button type="submit">Konfirmasi</button>
        </form>
      </body>
    </html>
    """
    res = detector.analyze(
        url="https://brimo-tarif-baru.xyz/",
        final_url="https://brimo-tarif-baru.xyz/",
        html=html,
    )
    assert res.verdict == Verdict.VERIFIED_ILLEGAL
    assert res.category == Category.PHISHING_SCAM
    assert "domain_brand" in res.confidence_groups
    assert "dom_action" in res.confidence_groups


def test_apk_scam_verified_illegal() -> None:
    detector = StrictDetector()
    html = """
    <html>
      <head><title>Cek Foto Paket J&T Express Anda Tertahan</title></head>
      <body>
        <h1>Paket Anda Tertahan di Gudang Kurir JNT</h1>
        <p>Silakan unduh aplikasi resi untuk melihat foto paket kurir sekarang.</p>
        <a href="/downloads/cek-resi-paket.apk">Download Aplikasi Resi (.APK)</a>
      </body>
    </html>
    """
    res = detector.analyze(
        url="https://jnt-cek-resi-paket.site/",
        final_url="https://jnt-cek-resi-paket.site/",
        html=html,
    )
    assert res.verdict == Verdict.VERIFIED_ILLEGAL
    assert res.category == Category.APK_SCAM


def test_news_article_about_judol_is_benign() -> None:
    detector = StrictDetector()
    html = """
    <html>
      <head>
        <title>Polri Tangkap Bandar Situs Slot Gacor dan Blokir Judi Online</title>
        <meta property="og:type" content="article" />
      </head>
      <body>
        <article>
          <h1>Bareskrim Polri Tangkap Tersangka Kasus Judi Online Slot Gacor</h1>
          <p>Artikel ini telah tayang di kantor berita nasional. Satgas judi online bersama Komdigi
          memblokir ribuan situs slot gacor maxwin dan togel online. Tim redaksi mengimbau masyarakat
          waspada modus penipuan deposit pulsa dan pasal 27 ayat 2 Undang-Undang ITE.</p>
          <p>Baca juga: Bahaya judi online bagi generasi muda.</p>
        </article>
      </body>
    </html>
    """
    res = detector.analyze(
        url="https://berita-daerah-contoh.id/nasional/polri-tangkap-bandar-slot-gacor",
        final_url="https://berita-daerah-contoh.id/nasional/polri-tangkap-bandar-slot-gacor",
        html=html,
    )
    assert res.verdict == Verdict.BENIGN
    assert res.is_news_or_benign_context is True


def test_official_bank_domain_always_benign() -> None:
    detector = StrictDetector()
    html = """
    <html>
      <head><title>KlikBCA Individual - Login</title></head>
      <body>
        <form><input name="user_id" /><input type="password" name="pin" /></form>
      </body>
    </html>
    """
    res = detector.analyze(
        url="https://ibank.klikbca.com/",
        final_url="https://ibank.klikbca.com/",
        html=html,
    )
    assert res.verdict == Verdict.BENIGN


def test_parked_gambling_domain_not_verified_illegal() -> None:
    detector = StrictDetector()
    html = """
    <html>
      <head><title>slotgacor888.xyz - Domain Is For Sale</title></head>
      <body>
        <h1>This domain is for sale!</h1>
        <p>Buy this domain via SedoParking. Inquire about this domain today.</p>
      </body>
    </html>
    """
    res = detector.analyze(
        url="https://slotgacor888.xyz/",
        final_url="https://slotgacor888.xyz/",
        html=html,
    )
    assert res.is_parked is True
    assert res.verdict != Verdict.VERIFIED_ILLEGAL
