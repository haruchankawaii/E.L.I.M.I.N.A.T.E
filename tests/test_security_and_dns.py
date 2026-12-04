"""Tests for anti-SSRF guardrails, URL normalization, and Dual-DNS ISP block classification."""

from patroli.dns_resolver import DualDNSResolver, is_isp_block_response
from patroli.models import ISPStatus
from patroli.security import is_public_ip, normalize_url


def test_anti_ssrf_blocks_private_and_loopback() -> None:
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("10.0.0.5") is False
    assert is_public_ip("192.168.1.1") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("0.0.0.0") is False
    assert is_public_ip("::1") is False
    assert is_public_ip("1.1.1.1") is True
    assert is_public_ip("8.8.8.8") is True

    assert normalize_url("http://127.0.0.1:8765/api/status") is None
    assert normalize_url("http://localhost/admin") is None
    assert normalize_url("http://192.168.0.1/") is None
    assert normalize_url("file:///etc/passwd") is None
    assert normalize_url("javascript:alert(1)") is None

    norm = normalize_url("HTTPS://Example.COM:443/path/?a=1&utm_source=fb#frag")
    assert norm == "https://example.com/path?a=1"


def test_dual_dns_isp_block_classification() -> None:
    # Local ISP redirects to Telkom TrustPositif sinkhole IP while DoH returns real IP
    status, reason = DualDNSResolver.classify_isp_status(
        doh_ips=["104.21.10.5"],
        local_ips=["36.86.63.185"],
        cname_chain=[],
    )
    assert status == ISPStatus.BLOCKED_BY_ISP
    assert reason and "local_sinkhole_ip" in reason

    # Local DNS returns NXDOMAIN while DoH resolves cleanly
    status, reason = DualDNSResolver.classify_isp_status(
        doh_ips=["104.21.10.5"],
        local_ips=[],
        cname_chain=[],
    )
    assert status == ISPStatus.BLOCKED_BY_ISP
    assert reason == "local_dns_nxdomain_vs_doh"

    # Both resolve to public IPs
    status, reason = DualDNSResolver.classify_isp_status(
        doh_ips=["104.21.10.5"],
        local_ips=["104.21.10.5"],
        cname_chain=[],
    )
    assert status == ISPStatus.ACTIVE_UNBLOCKED
    assert reason is None


def test_isp_block_page_detection() -> None:
    assert is_isp_block_response("https://lamanlabuh.aduankonten.id/", "Situs Diblokir", "") is True
    assert (
        is_isp_block_response(
            "https://contohjudol.xyz/",
            "Internet Positif",
            "Situs Diblokir oleh Kementerian Komunikasi dan Digital sesuai UU ITE",
        )
        is True
    )
    assert is_isp_block_response("https://example.com/", "Example Domain", "<p>Hello world</p>") is False
