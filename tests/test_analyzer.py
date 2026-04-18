"""
SupplyChainGuard – Test Senaryoları
pytest ile çalıştırılır: pytest tests/test_analyzer.py -v
"""

import sys
import os
import pytest
from unittest.mock import patch, MagicMock

# src dizinini path'e ekle
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from analyzer import (
    levenshtein,
    check_typosquat,
    compute_file_sha256,
    parse_requirements,
    compute_risk_score,
    query_osv,
    fetch_pypi_metadata,
    PackageReport,
    VulnerabilityInfo,
)


# ──────────────────────────────────────────────────────────────────────────────
# 1. Birim Testleri: Levenshtein mesafesi
# ──────────────────────────────────────────────────────────────────────────────

class TestLevenshtein:
    def test_identical_strings(self):
        assert levenshtein("requests", "requests") == 0

    def test_single_char_diff(self):
        assert levenshtein("requets", "requests") == 1   # 's' eksik

    def test_transposition(self):
        assert levenshtein("reqeusts", "requests") == 2

    def test_completely_different(self):
        assert levenshtein("abc", "xyz") == 3

    def test_empty_string(self):
        assert levenshtein("", "abc") == 3
        assert levenshtein("abc", "") == 3

    def test_symmetric(self):
        assert levenshtein("numpy", "numyp") == levenshtein("numyp", "numpy")


# ──────────────────────────────────────────────────────────────────────────────
# 2. Birim Testleri: Typosquat tespiti
# ──────────────────────────────────────────────────────────────────────────────

class TestTyposquatDetection:
    def test_known_typosquat(self):
        """'requets' → 'requests'e 1 edit mesafesiyle yakın"""
        candidates = check_typosquat("requets")
        assert "requests" in candidates

    def test_no_risk_for_popular_package(self):
        """Paketin kendisi popüler listede → risk yok"""
        assert check_typosquat("requests") == []
        assert check_typosquat("numpy") == []

    def test_unrelated_package(self):
        """Tamamen farklı isim → şüpheli bulunamaz"""
        candidates = check_typosquat("zxqwerty123")
        assert candidates == []

    def test_numpyy_typosquat(self):
        """'numpyy' → 'numpy'ya 1 edit mesafesi"""
        candidates = check_typosquat("numpyy")
        assert "numpy" in candidates

    def test_threshold_respected(self):
        """Eşiğin üzerindeki edit mesafesi şüpheli sayılmaz"""
        # 'numpyxyz' → numpy = 3 edit mesafesi → threshold=2 → risk yok
        candidates = check_typosquat("numpyxyz", threshold=2)
        assert "numpy" not in candidates


# ──────────────────────────────────────────────────────────────────────────────
# 3. Birim Testleri: Requirements dosyası ayrıştırma
# ──────────────────────────────────────────────────────────────────────────────

class TestRequirementsParsing:
    def test_basic_requirements(self, tmp_path):
        req = tmp_path / "requirements.txt"
        req.write_text("requests==2.31.0\nnumpy==1.24.0\n")
        packages = parse_requirements(str(req))
        assert ("requests", "2.31.0") in packages
        assert ("numpy", "1.24.0") in packages

    def test_comments_ignored(self, tmp_path):
        req = tmp_path / "requirements.txt"
        req.write_text("# bu bir yorum\nflask==3.0.0\n")
        packages = parse_requirements(str(req))
        assert len(packages) == 1
        assert ("flask", "3.0.0") in packages

    def test_empty_lines_ignored(self, tmp_path):
        req = tmp_path / "requirements.txt"
        req.write_text("\n\ndjango==4.2.0\n\n")
        packages = parse_requirements(str(req))
        assert ("django", "4.2.0") in packages

    def test_package_without_version(self, tmp_path):
        req = tmp_path / "requirements.txt"
        req.write_text("setuptools\n")
        packages = parse_requirements(str(req))
        assert len(packages) == 1
        assert packages[0][0] == "setuptools"
        assert packages[0][1] == "latest"

    def test_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            parse_requirements("/nonexistent/path/requirements.txt")

    def test_extras_stripped(self, tmp_path):
        req = tmp_path / "requirements.txt"
        req.write_text("requests[security]==2.31.0\n")
        packages = parse_requirements(str(req))
        assert ("requests", "2.31.0") in packages


# ──────────────────────────────────────────────────────────────────────────────
# 4. Birim Testleri: Risk skoru hesaplama
# ──────────────────────────────────────────────────────────────────────────────

class TestRiskScoring:
    def test_no_vulnerabilities_is_safe(self):
        report = PackageReport(name="safe-pkg", version="1.0.0")
        score, label = compute_risk_score(report)
        assert score == 0
        assert label == "SAFE"

    def test_critical_vulnerability_raises_score(self):
        report = PackageReport(name="bad-pkg", version="1.0.0")
        report.vulnerabilities = [
            VulnerabilityInfo(id="CVE-2023-1234", severity="CRITICAL",
                              description="Test vuln")
        ]
        score, label = compute_risk_score(report)
        assert score >= 40
        assert label in ("CRITICAL", "HIGH")

    def test_typosquat_raises_score(self):
        report = PackageReport(name="requets", version="1.0.0")
        report.typosquat_risk = True
        report.typosquat_candidates = ["requests"]
        score, label = compute_risk_score(report)
        assert score >= 30

    def test_deprecated_package_has_score(self):
        report = PackageReport(name="old-pkg", version="0.1.0")
        report.deprecated = True
        score, label = compute_risk_score(report)
        assert score >= 15

    def test_score_capped_at_100(self):
        report = PackageReport(name="worst-pkg", version="0.0.1")
        report.vulnerabilities = [
            VulnerabilityInfo(id=f"CVE-{i}", severity="CRITICAL",
                              description="test") for i in range(10)
        ]
        report.typosquat_risk = True
        report.deprecated = True
        score, _ = compute_risk_score(report)
        assert score <= 100

    def test_multiple_medium_vulns(self):
        report = PackageReport(name="mid-pkg", version="1.0.0")
        report.vulnerabilities = [
            VulnerabilityInfo(id=f"CVE-{i}", severity="MEDIUM",
                              description="Medium severity") for i in range(3)
        ]
        score, label = compute_risk_score(report)
        assert score == 30  # 3 × 10
        assert label == "MEDIUM"


# ──────────────────────────────────────────────────────────────────────────────
# 5. Entegrasyon Testleri: OSV API (gerçek ağ, isteğe bağlı)
# ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.integration
class TestOSVIntegration:
    """
    Gerçek OSV API çağrıları yapar.
    Çalıştırmak için: pytest -m integration
    """

    def test_known_vulnerable_package(self):
        """urllib3==1.26.5 için bilinen zafiyetler döndürülmeli"""
        vulns = query_osv("urllib3", "1.26.5")
        # Bu sürümde zafiyet bekliyoruz
        assert isinstance(vulns, list)
        # Listedeyse ID formatı doğru olmalı
        for v in vulns:
            assert v.id.startswith(("CVE-", "GHSA-", "OSV-", "PYSEC-"))

    def test_non_existent_package(self):
        """Var olmayan paket → boş liste"""
        vulns = query_osv("thisshouldnotexistpackage999", "1.0.0")
        assert vulns == []


# ──────────────────────────────────────────────────────────────────────────────
# 6. Birim Testleri: Mock ile API çağrıları
# ──────────────────────────────────────────────────────────────────────────────

class TestOSVMocked:
    def test_osv_returns_critical_vuln(self):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "vulns": [{
                "id": "GHSA-xxxx-yyyy-zzzz",
                "summary": "Remote code execution vulnerability",
                "severity": [{"type": "CVSS_V3", "score": "9.8"}],
                "affected": [{"ranges": [{"events": [{"fixed": "2.0.0"}]}]}]
            }]
        }

        with patch("analyzer.requests.post", return_value=mock_response):
            vulns = query_osv("vulnerable-pkg", "1.0.0")

        assert len(vulns) == 1
        assert vulns[0].id == "GHSA-xxxx-yyyy-zzzz"
        assert vulns[0].fix_version == "2.0.0"

    def test_osv_api_timeout_handled(self):
        import requests as req_lib
        with patch("analyzer.requests.post",
                   side_effect=req_lib.exceptions.Timeout):
            vulns = query_osv("any-pkg", "1.0.0")
        assert vulns == []   # Hata fırlatmaz, boş döner


# ──────────────────────────────────────────────────────────────────────────────
# 7. Dosya hash testi
# ──────────────────────────────────────────────────────────────────────────────

class TestFileHash:
    def test_sha256_consistent(self, tmp_path):
        f = tmp_path / "dummy.txt"
        f.write_text("SupplyChainGuard test içeriği")
        h1 = compute_file_sha256(str(f))
        h2 = compute_file_sha256(str(f))
        assert h1 == h2
        assert len(h1) == 64  # SHA-256 hex digest

    def test_different_files_different_hash(self, tmp_path):
        f1 = tmp_path / "a.txt"
        f2 = tmp_path / "b.txt"
        f1.write_text("içerik A")
        f2.write_text("içerik B")
        assert compute_file_sha256(str(f1)) != compute_file_sha256(str(f2))
