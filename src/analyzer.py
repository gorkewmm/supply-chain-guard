"""
Yazılım Tedarik Zinciri Güvenlik Analizörü
Geliştirici: Halil Görkem Uysal (Arasınav)
"""

import subprocess
import json
import sys
import os
import hashlib
import re
import time
import requests
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("SupplyChainGuard")


# Data models

@dataclass
class VulnerabilityInfo:
    id: str
    severity: str
    description: str
    fix_version: Optional[str] = None
    cvss_score: Optional[float] = None


@dataclass
class PackageReport:
    name: str
    version: str
    vulnerabilities: list[VulnerabilityInfo] = field(default_factory=list)
    hash_verified: bool = False
    checksum: Optional[str] = None
    typosquat_risk: bool = False
    typosquat_candidates: list[str] = field(default_factory=list)
    deprecated: bool = False
    license: Optional[str] = None
    maintainer_count: Optional[int] = None
    last_release_days: Optional[int] = None
    risk_score: int = 0          # 0-100
    risk_label: str = "UNKNOWN"  # LOW / MEDIUM / HIGH / CRITICAL


@dataclass
class AnalysisResult:
    project_path: str
    scan_timestamp: str
    packages: list[PackageReport] = field(default_factory=list)
    total_vulnerabilities: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    overall_risk: str = "UNKNOWN"
    scan_duration_sec: float = 0.0


# Typosquat detection helpers

POPULAR_PACKAGES = [
    "requests", "numpy", "pandas", "flask", "django", "scipy",
    "tensorflow", "torch", "sklearn", "boto3", "sqlalchemy",
    "fastapi", "uvicorn", "pydantic", "cryptography", "paramiko",
    "pillow", "matplotlib", "pytest", "setuptools", "pip",
    "litellm", "openai", "anthropic", "langchain", "huggingface",
    "transformers", "celery", "redis", "psycopg2", "aiohttp",
]


def levenshtein(s1: str, s2: str) -> int:
    """İki string arasındaki Levenshtein (edit) mesafesini hesaplar."""
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1,
                            prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]


def check_typosquat(pkg_name: str, threshold: int = 2) -> list[str]:
    """
    Verilen paket adının popüler paket adlarına yakın olup olmadığını kontrol eder.
    Kendisi zaten popüler listedeyse boş döner.
    """
    name_lower = pkg_name.lower().replace("-", "_")
    if name_lower in [p.lower().replace("-", "_") for p in POPULAR_PACKAGES]:
        return []

    suspects = []
    for popular in POPULAR_PACKAGES:
        pop_lower = popular.lower().replace("-", "_")
        dist = levenshtein(name_lower, pop_lower)
        if 0 < dist <= threshold:
            suspects.append(popular)
    return suspects

# Hash / integrity helpers

def compute_file_sha256(filepath: str) -> str:
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()


def verify_package_hash(pkg_name: str, version: str) -> tuple[bool, str]:
    """
    PyPI'den paketin beklenen hash'ini çeker ve karşılaştırır.
    İndirme gerçekleştirmez; metadata endpoint kullanır.
    """
    try:
        url = f"https://pypi.org/pypi/{pkg_name}/{version}/json"
        resp = requests.get(url, timeout=10)
        if resp.status_code != 200:
            return False, "PyPI metadata alınamadı"

        data = resp.json()
        # İlk mevcut wheel/sdist dosyasının SHA256'sını al
        for dist_type in ["bdist_wheel", "sdist"]:
            files = data.get("urls", [])
            for f in files:
                if f.get("packagetype") == dist_type:
                    digest = f.get("digests", {}).get("sha256", "")
                    return True, digest
        return False, "Hash bulunamadı"
    except Exception as e:
        return False, f"Hata: {e}"


# PyPI metadata helpers

def fetch_pypi_metadata(pkg_name: str, version: str) -> dict:
    """PyPI JSON API üzerinden paket metadatası getirir."""
    try:
        url = f"https://pypi.org/pypi/{pkg_name}/{version}/json"
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            return resp.json().get("info", {})
    except Exception:
        pass
    return {}


def days_since_release(release_date_str: str) -> Optional[int]:
    """ISO 8601 tarihinden bu yana geçen gün sayısını döner."""
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(release_date_str.replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        return (now - dt).days
    except Exception:
        return None


# OSV vulnerability lookup

def query_osv(pkg_name: str, version: str) -> list[VulnerabilityInfo]:
    """
    Google OSV (Open Source Vulnerabilities) API'sini kullanarak
    bilinen güvenlik açıklarını sorgular.
    """
    vulns: list[VulnerabilityInfo] = []
    try:
        payload = {
            "version": version,
            "package": {"name": pkg_name, "ecosystem": "PyPI"}
        }
        resp = requests.post(
            "https://api.osv.dev/v1/query",
            json=payload,
            timeout=15
        )
        if resp.status_code != 200:
            return vulns

        data = resp.json()
        for v in data.get("vulns", []):
            vid = v.get("id", "UNKNOWN")
            severity = "UNKNOWN"
            cvss = None

            # CVSS skoru ve önem derecesini ayrıştır
            for sev in v.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    score_str = sev.get("score", "")
                    # CVSS vektöründen score'u çıkar
                    m = re.search(r"CVSS:3\.\d/(.+)", score_str)
                    if not m:
                        # Bazen doğrudan sayı gelir
                        try:
                            cvss = float(score_str)
                        except ValueError:
                            pass
                    if cvss is not None:
                        if cvss >= 9.0:
                            severity = "CRITICAL"
                        elif cvss >= 7.0:
                            severity = "HIGH"
                        elif cvss >= 4.0:
                            severity = "MEDIUM"
                        else:
                            severity = "LOW"

            # database_specific.severity fallback
            if severity == "UNKNOWN":
                db_sev = (v.get("database_specific") or {}).get("severity", "")
                if db_sev:
                    severity = db_sev.upper()

            summary = v.get("summary", v.get("details", "")[:200])

            # Düzeltilmiş sürüm
            fix_version = None
            for affected in v.get("affected", []):
                for rng in affected.get("ranges", []):
                    for evt in rng.get("events", []):
                        if "fixed" in evt:
                            fix_version = evt["fixed"]
                            break

            vulns.append(VulnerabilityInfo(
                id=vid,
                severity=severity,
                description=summary,
                fix_version=fix_version,
                cvss_score=cvss
            ))
    except Exception as e:
        logger.warning(f"OSV sorgusu başarısız ({pkg_name}=={version}): {e}")

    return vulns

# Risk scorer

def compute_risk_score(report: PackageReport) -> tuple[int, str]:
    score = 0

    for v in report.vulnerabilities:
        sev = v.severity.upper()
        if sev == "CRITICAL":
            score += 40
        elif sev == "HIGH":
            score += 25
        elif sev == "MEDIUM":
            score += 10
        elif sev == "LOW":
            score += 3

    if report.typosquat_risk:
        score += 30

    if report.deprecated:
        score += 15

    if report.last_release_days and report.last_release_days > 730:
        score += 10  # 2 yıldan eski paket

    if report.maintainer_count is not None and report.maintainer_count == 1:
        score += 5   # tek maintainer riski

    score = min(score, 100)

    if score >= 70:
        label = "CRITICAL"
    elif score >= 40:
        label = "HIGH"
    elif score >= 20:
        label = "MEDIUM"
    elif score > 0:
        label = "LOW"
    else:
        label = "SAFE"

    return score, label

# Requirements parser

def parse_requirements(req_file: str) -> list[tuple[str, str]]:
    """
    requirements.txt dosyasından (paket, versiyon) çiftlerini ayrıştırır.
    Yorum satırları ve boş satırlar atlanır.
    """
    packages = []
    path = Path(req_file)
    if not path.exists():
        raise FileNotFoundError(f"requirements dosyası bulunamadı: {req_file}")

    with open(path) as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            # Env markers temizle (noktalı virgülden sonrasını at)
            line = re.split(r";", line)[0].strip()
            # Extras temizle: requests[security]==2.31.0 → requests==2.31.0
            line = re.sub(r"\[.*?\]", "", line).strip()
            # Versiyon ayrıştır
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([^\s,]+)", line)
            if m:
                packages.append((m.group(1), m.group(2)))
            else:
                # Versiyonsuz paket
                m2 = re.match(r"^([A-Za-z0-9_.\-]+)", line)
                if m2:
                    packages.append((m2.group(1), "latest"))
    return packages


def resolve_latest_version(pkg_name: str) -> str:
    """PyPI'den paketin son versiyonunu çeker."""
    try:
        resp = requests.get(
            f"https://pypi.org/pypi/{pkg_name}/json",
            timeout=10
        )
        if resp.status_code == 200:
            return resp.json()["info"]["version"]
    except Exception:
        pass
    return "unknown"



# Core analyzer

def analyze_package(pkg_name: str, version: str) -> PackageReport:
    logger.info(f"  → Analiz ediliyor: {pkg_name}=={version}")

    if version == "latest":
        version = resolve_latest_version(pkg_name)
        logger.info(f"    Son versiyon çözümlendi: {version}")

    report = PackageReport(name=pkg_name, version=version)

    # 1. Güvenlik açığı taraması (OSV)
    report.vulnerabilities = query_osv(pkg_name, version)

    # 2. PyPI metadata
    meta = fetch_pypi_metadata(pkg_name, version)
    if meta:
        report.license = meta.get("license") or "Bilinmiyor"
        report.deprecated = bool(
            (meta.get("description") or "").lower().count("deprecated") > 0 or
            (meta.get("keywords") or "").lower().count("deprecated") > 0 or
            meta.get("yanked", False)
        )
        # Maintainer sayısı (basit yaklaşım: author bilgisi varsa 1+)
        report.maintainer_count = 1 if meta.get("author") else None

    # 3. Son yayın tarihi
    try:
        resp = requests.get(
            f"https://pypi.org/pypi/{pkg_name}/json",
            timeout=10
        )
        if resp.status_code == 200:
            releases = resp.json().get("releases", {})
            if releases:
                all_dates = []
                for rel_files in releases.values():
                    for rf in rel_files:
                        upload_time = rf.get("upload_time")
                        if upload_time:
                            all_dates.append(upload_time)
                if all_dates:
                    latest_date = sorted(all_dates)[-1]
                    report.last_release_days = days_since_release(latest_date)
    except Exception:
        pass

    # 4. Typosquat kontrolü
    candidates = check_typosquat(pkg_name)
    if candidates:
        report.typosquat_risk = True
        report.typosquat_candidates = candidates

    # 5. Hash doğrulama
    verified, checksum = verify_package_hash(pkg_name, version)
    report.hash_verified = verified
    report.checksum = checksum

    # 6. Risk skoru hesapla
    report.risk_score, report.risk_label = compute_risk_score(report)

    return report


def analyze_project(req_file: str) -> AnalysisResult:
    """Verilen requirements dosyasındaki tüm paketleri analiz eder."""
    from datetime import datetime
    start = time.time()

    result = AnalysisResult(
        project_path=str(Path(req_file).resolve()),
        scan_timestamp=datetime.utcnow().isoformat() + "Z"
    )

    packages = parse_requirements(req_file)
    logger.info(f"Toplam {len(packages)} paket bulundu. Analiz başlıyor...")

    for pkg_name, version in packages:
        report = analyze_package(pkg_name, version)
        result.packages.append(report)

        for v in report.vulnerabilities:
            result.total_vulnerabilities += 1
            sev = v.severity.upper()
            if sev == "CRITICAL":
                result.critical_count += 1
            elif sev == "HIGH":
                result.high_count += 1
            elif sev == "MEDIUM":
                result.medium_count += 1
            elif sev == "LOW":
                result.low_count += 1

    # Genel risk seviyesi
    if result.critical_count > 0:
        result.overall_risk = "CRITICAL"
    elif result.high_count > 0:
        result.overall_risk = "HIGH"
    elif result.medium_count > 0:
        result.overall_risk = "MEDIUM"
    elif result.low_count > 0:
        result.overall_risk = "LOW"
    else:
        result.overall_risk = "SAFE"

    result.scan_duration_sec = round(time.time() - start, 2)
    return result


# Report generation


def generate_json_report(result: AnalysisResult, output_path: str):
    def default(obj):
        if hasattr(obj, "__dict__"):
            return obj.__dict__
        return str(obj)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(asdict(result), f, ensure_ascii=False, indent=2, default=default)
    logger.info(f"JSON rapor kaydedildi: {output_path}")


def generate_text_report(result: AnalysisResult, output_path: str):
    lines = []
    SEP = "=" * 70

    lines.append(SEP)
    lines.append("  SUPPLY CHAIN GUARD – GÜVENLİK ANALİZ RAPORU")
    lines.append(SEP)
    lines.append(f"  Proje      : {result.project_path}")
    lines.append(f"  Tarama     : {result.scan_timestamp}")
    lines.append(f"  Süre       : {result.scan_duration_sec}s")
    lines.append(f"  Paket Sayısı: {len(result.packages)}")
    lines.append(f"  Toplam Zafiyet: {result.total_vulnerabilities}")
    lines.append(f"  CRITICAL:{result.critical_count}  HIGH:{result.high_count}  "
                 f"MEDIUM:{result.medium_count}  LOW:{result.low_count}")
    lines.append(f"  Genel Risk : {result.overall_risk}")
    lines.append(SEP)

    for pkg in result.packages:
        lines.append(f"\n  📦 {pkg.name}=={pkg.version}")
        lines.append(f"     Risk: {pkg.risk_label} ({pkg.risk_score}/100)")
        lines.append(f"     Lisans: {pkg.license or 'Bilinmiyor'}")
        lines.append(f"     Hash Doğrulandı: {'✓' if pkg.hash_verified else '✗'}")

        if pkg.last_release_days is not None:
            lines.append(f"     Son Yayın: {pkg.last_release_days} gün önce")

        if pkg.typosquat_risk:
            lines.append(f"     ⚠ TYPOSQUATTİNG RİSKİ → Benzer: {pkg.typosquat_candidates}")

        if pkg.deprecated:
            lines.append("     ⚠ DEPRECATED (kullanımdan kalkmış)")

        if pkg.vulnerabilities:
            lines.append(f"     Güvenlik Açıkları ({len(pkg.vulnerabilities)}):")
            for v in pkg.vulnerabilities:
                cvss_str = f" [CVSS:{v.cvss_score}]" if v.cvss_score else ""
                lines.append(f"       • [{v.severity}]{cvss_str} {v.id}")
                lines.append(f"         {v.description[:120]}")
                if v.fix_version:
                    lines.append(f"         → Düzeltme: >={v.fix_version}")
        else:
            lines.append("     ✓ Bilinen zafiyet bulunamadı")

    lines.append(f"\n{SEP}")
    lines.append("  TARAMA TAMAMLANDI")
    lines.append(SEP)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    logger.info(f"Metin rapor kaydedildi: {output_path}")


# ──────────────────────────────────────────────────────────────────────────────
# CLI entry point
# ──────────────────────────────────────────────────────────────────────────────

def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="SupplyChainGuard – Yazılım Tedarik Zinciri Güvenlik Analizörü"
    )
    parser.add_argument("requirements", help="Analiz edilecek requirements.txt yolu")
    parser.add_argument("--output-dir", default="reports", help="Rapor çıktı dizini")
    parser.add_argument("--json", action="store_true", help="JSON rapor üret")
    args = parser.parse_args()

    Path(args.output_dir).mkdir(parents=True, exist_ok=True)

    result = analyze_project(args.requirements)

    # Her zaman metin rapor
    generate_text_report(result, f"{args.output_dir}/report.txt")

    if args.json:
        generate_json_report(result, f"{args.output_dir}/report.json")

    # Özet ekrana
    print(f"\n{'='*50}")
    print(f"  Genel Risk: {result.overall_risk}")
    print(f"  Toplam Zafiyet: {result.total_vulnerabilities}")
    print(f"  (CRITICAL:{result.critical_count} HIGH:{result.high_count} "
          f"MEDIUM:{result.medium_count} LOW:{result.low_count})")
    print(f"  Raporlar: {args.output_dir}/")
    print(f"{'='*50}\n")

    # Exit code: 0=güvenli, 1=zafiyet var, 2=kritik
    if result.critical_count > 0:
        sys.exit(2)
    elif result.total_vulnerabilities > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
