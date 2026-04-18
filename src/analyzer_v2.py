"""
SupplyChainGuard v2.0 - Enhanced Security Analysis
Geliştirici: Halil Görkem Uysal
Iyileştirmeler: Rate limiting, parallelization, dependency confusion detection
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
from typing import Optional, List, Dict
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from enum import Enum
import statistics

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("SupplyChainGuard")


# ════════════════════════════════════════════════════════════════════════════
# CIRCUIT BREAKER PATTERN
# ════════════════════════════════════════════════════════════════════════════

class CircuitBreakerState(Enum):
    CLOSED = "CLOSED"      # Normal operation
    OPEN = "OPEN"          # Too many failures, reject requests
    HALF_OPEN = "HALF_OPEN"  # Testing if service recovered


class CircuitBreaker:
    """
    Circuit breaker for API calls to prevent cascading failures
    """
    def __init__(self, failure_threshold: int = 5, timeout: int = 60):
        self.failure_threshold = failure_threshold
        self.timeout = timeout
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = None
        self.state = CircuitBreakerState.CLOSED

    def call(self, func, *args, **kwargs):
        """Execute function with circuit breaker protection"""
        if self.state == CircuitBreakerState.OPEN:
            if time.time() - self.last_failure_time > self.timeout:
                logger.info("Circuit breaker transitioning to HALF_OPEN")
                self.state = CircuitBreakerState.HALF_OPEN
                self.success_count = 0
            else:
                raise Exception("Circuit breaker is OPEN - service unavailable")

        try:
            result = func(*args, **kwargs)
            self._on_success()
            return result
        except Exception as e:
            self._on_failure()
            raise

    def _on_success(self):
        """Record successful call"""
        self.failure_count = 0
        if self.state == CircuitBreakerState.HALF_OPEN:
            self.success_count += 1
            if self.success_count >= 2:
                logger.info("Circuit breaker closing - service recovered")
                self.state = CircuitBreakerState.CLOSED

    def _on_failure(self):
        """Record failed call"""
        self.failure_count += 1
        self.last_failure_time = time.time()
        if self.failure_count >= self.failure_threshold:
            logger.error(f"Circuit breaker opening after {self.failure_count} failures")
            self.state = CircuitBreakerState.OPEN


osv_breaker = CircuitBreaker(failure_threshold=5, timeout=60)
pypi_breaker = CircuitBreaker(failure_threshold=5, timeout=60)


# ════════════════════════════════════════════════════════════════════════════
# DATA MODELS (Enhanced)
# ════════════════════════════════════════════════════════════════════════════

dataclass
class VulnerabilityInfo:
    id: str
    severity: str
    description: str
    fix_version: Optional[str] = None
    cvss_score: Optional[float] = None
    affected_versions: Optional[str] = None


dataclass
class DependencyConfusionRisk:
    risk_level: str  # LOW, MEDIUM, HIGH, CRITICAL
    details: str
    similar_packages: List[str] = field(default_factory=list)


dataclass
class PackageReport:
    name: str
    version: str
    vulnerabilities: List[VulnerabilityInfo] = field(default_factory=list)
    hash_verified: bool = False
    checksum: Optional[str] = None
    typosquat_risk: bool = False
    typosquat_candidates: List[str] = field(default_factory=list)
    deprecated: bool = False
    license: Optional[str] = None
    maintainer_count: Optional[int] = None
    last_release_days: Optional[int] = None
    risk_score: int = 0
    risk_label: str = "UNKNOWN"
    dependency_confusion_risk: Optional[DependencyConfusionRisk] = None
    analysis_time_ms: float = 0.0


dataclass
class AnalysisResult:
    project_path: str
    scan_timestamp: str
    packages: List[PackageReport] = field(default_factory=list)
    total_vulnerabilities: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    overall_risk: str = "UNKNOWN"
    scan_duration_sec: float = 0.0
    parallel_workers: int = 1
    cache_hits: int = 0
    cache_misses: int = 0


# ════════════════════════════════════════════════════════════════════════════
# RESPONSE CACHING
# ════════════════════════════════════════════════════════════════════════════

class ResponseCache:
    """Simple in-memory cache for API responses"""
    def __init__(self, ttl_seconds: int = 3600):
        self.cache: Dict[str, tuple] = {}
        self.ttl = ttl_seconds
        self.hits = 0
        self.misses = 0

    def get(self, key: str):
        """Get cached value if not expired"""
        if key in self.cache:
            value, timestamp = self.cache[key]
            if time.time() - timestamp < self.ttl:
                self.hits += 1
                logger.debug(f"Cache hit: {key}")
                return value
            else:
                del self.cache[key]
        self.misses += 1
        return None

    def set(self, key: str, value):
        """Store value with timestamp"""
        self.cache[key] = (value, time.time())
        logger.debug(f"Cache set: {key}")

    def clear(self):
        """Clear entire cache"""
        self.cache.clear()


osv_cache = ResponseCache(ttl_seconds=3600)
pypi_cache = ResponseCache(ttl_seconds=7200)


# ════════════════════════════════════════════════════════════════════════════
# RETRY LOGIC WITH EXPONENTIAL BACKOFF
# ════════════════════════════════════════════════════════════════════════════

def retry_with_backoff(func, max_retries: int = 3, base_delay: float = 1.0):
    """Retry function with exponential backoff: 1s, 2s, 4s, 8s..."""
    last_exception = None
    for attempt in range(max_retries):
        try:
            return func()
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
            last_exception = e
            if attempt < max_retries - 1:
                delay = base_delay * (2 ** attempt)
                logger.warning(f"Attempt {attempt + 1} failed, retrying in {delay}s: {e}")
                time.sleep(delay)
            else:
                logger.error(f"All {max_retries} attempts failed")
                raise

    raise last_exception


# ════════════════════════════════════════════════════════════════════════════
# TYPOSQUAT DETECTION (ENHANCED)
# ════════════════════════════════════════════════════════════════════════════

POPULAR_PACKAGES = [
    "requests", "numpy", "pandas", "flask", "django", "scipy",
    "tensorflow", "torch", "sklearn", "boto3", "sqlalchemy",
    "fastapi", "uvicorn", "pydantic", "cryptography", "paramiko",
    "pillow", "matplotlib", "pytest", "setuptools", "pip",
    "litellm", "openai", "anthropic", "langchain", "huggingface",
    "transformers", "celery", "redis", "psycopg2", "aiohttp",
]

HOMOGRAPH_MAP = str.maketrans({
    'I': 'l',  # Capital I → lowercase L
    'O': '0',  # Capital O → zero
    'l': 'l',  # Normalize
    '1': 'l',  # One → l
    '0': 'o',  # Zero → o
})


def levenshtein(s1: str, s2: str) -> int:
    """Calculate Levenshtein (edit) distance"""
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]


def check_typosquat_enhanced(pkg_name: str, threshold: int = 2) -> Dict[str, list]:
    """Enhanced typosquat detection using multiple heuristics:
    1. Levenshtein distance
    2. Homograph attacks (I/O/l/1/0 confusion)
    3. Character squishing (rn→m, etc.)"""
    name_lower = pkg_name.lower().replace("-", "_")
    
    # Check if already popular
    if name_lower in [p.lower().replace("-", "_") for p in POPULAR_PACKAGES]:
        return {"levenshtein": [], "homograph": [], "squishing": []}

    suspects = {
        "levenshtein": [],
        "homograph": [],
        "squishing": [],
    }

    # 1. Levenshtein distance detection
    for popular in POPULAR_PACKAGES:
        pop_lower = popular.lower().replace("-", "_")
        dist = levenshtein(name_lower, pop_lower)
        if 0 < dist <= threshold:
            suspects["levenshtein"].append(popular)

    # 2. Homograph detection
    normalized = name_lower.translate(HOMOGRAPH_MAP)
    for popular in POPULAR_PACKAGES:
        pop_lower = popular.lower().replace("-", "_")
        norm_pop = pop_lower.translate(HOMOGRAPH_MAP)
        if normalized == norm_pop and popular not in suspects["levenshtein"]:
            suspects["homograph"].append(popular)

    # 3. Character squishing (rn→m, 1l→ll, etc.)
    # Check if removing/collapsing characters creates popular package
    char_collapse_variants = [
        name_lower.replace("rn", "m"),
        name_lower.replace("1", "l"),
        name_lower.replace("0", "o"),
    ]
    for variant in char_collapse_variants:
        for popular in POPULAR_PACKAGES:
            pop_lower = popular.lower().replace("-", "_")
            if variant == pop_lower and popular not in suspects["squishing"]:
                suspects["squishing"].append(popular)

    return suspects


# ════════════════════════════════════════════════════════════════════════════
# DEPENDENCY CONFUSION DETECTION
# ════════════════════════════════════════════════════════════════════════════

PRIVATE_NAMING_PATTERNS = [
    r"^internal[-_]$",
    r"^company[-_]$",
    r"^private[-_]$",
    r"^dev[-_]$",
    r"^proprietary[-_]$",
    r"[-_]internal$",
    r"[-_]private$",
]


def detect_dependency_confusion(pkg_name: str, version: str) -> Optional[DependencyConfusionRisk]:
    """Detect potential dependency confusion attacks:
    1. Private naming patterns in public PyPI
    2. Suspicious version jumps (1.0 → 999.0)
    3. Similar package names"""
    
    risk_level = "LOW"
    details = []

    # 1. Check for private naming patterns
    for pattern in PRIVATE_NAMING_PATTERNS:
        if re.match(pattern, pkg_name.lower()):
            risk_level = "HIGH"
            details.append(f"Package uses private naming pattern: {pattern}")
            break

    # 2. Check for suspicious version
    try:
        # Simple version parsing (not full semantic versioning)
        parts = version.split(".")
        if parts and parts[0].isdigit():
            major = int(parts[0])
            if major > 100:
                risk_level = "MEDIUM" if risk_level == "LOW" else "HIGH"
                details.append(f"Suspicious major version: {major}")
    except Exception:
        pass

    # 3. Look for similar package names in namespace
    similar_variants = [
        pkg_name.replace("-", "_"),
        pkg_name.replace("_", "-"),
        pkg_name.lower(),
        pkg_name.upper(),
    ]
    
    if risk_level != "LOW":
        return DependencyConfusionRisk(
            risk_level=risk_level,
            details=" | ".join(details),
            similar_packages=similar_variants
        )
    
    return None


# ════════════════════════════════════════════════════════════════════════════
# IMPROVED CVSS PARSING
# ════════════════════════════════════════════════════════════════════════════

def parse_cvss_score(severity_list: List[Dict]) -> Optional[float]:
    """Robust CVSS score extraction handling multiple formats:
    - "CVSS:3.1/AV:N/AC:L/..." → extract score
    - "9.8" → direct number
    - Other formats → None"""
    for severity in severity_list:
        if severity.get("type") != "CVSS_V3":
            continue

        score_str = severity.get("score", "").strip()
        
        # Try direct float conversion
        try:
            return float(score_str)
        except ValueError:
            pass

        # Try extracting from CVSS vector with suffix: "...9.8)"
        match = re.search(r"\((\d+\.\d*)\)$", score_str)
        if match:
            try:
                return float(match.group(1))
            except ValueError:
                pass

        # Try CVSS vector parsing (last resort)
        if score_str.startswith("CVSS:3"):
            # CVSS vectors encode severity, attempt basic extraction
            if "C:H" in score_str and "I:H" in score_str:
                return 9.0  # High severity indicator

    logger.debug(f"Could not parse CVSS from: {severity_list}")
    return None


# ════════════════════════════════════════════════════════════════════════════
# OSV VULNERABILITY QUERY (Enhanced)
# ════════════════════════════════════════════════════════════════════════════

def query_osv(pkg_name: str, version: str) -> List[VulnerabilityInfo]:
    """Query Google OSV API with retry logic and circuit breaker"""
    cache_key = f"{pkg_name}:{version}"
    cached = osv_cache.get(cache_key)
    if cached is not None:
        return cached

    vulns: List[VulnerabilityInfo] = []
    
def _query():
        payload = {
            "version": version,
            "package": {"name": pkg_name, "ecosystem": "PyPI"}
        }
        resp = requests.post(
            "https://api.osv.dev/v1/query",
            json=payload,
            timeout=15
        )
        resp.raise_for_status()
        return resp.json()

    try:
        data = osv_breaker.call(lambda: retry_with_backoff(_query))
        
        for v in data.get("vulns", []):
            vid = v.get("id", "UNKNOWN")
            severity = "UNKNOWN"
            cvss = None

            # Parse CVSS score
            cvss = parse_cvss_score(v.get("severity", []))
            
            # Determine severity from CVSS
            if cvss is not None:
                if cvss >= 9.0:
                    severity = "CRITICAL"
                elif cvss >= 7.0:
                    severity = "HIGH"
                elif cvss >= 4.0:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"
            else:
                # Fallback to database_specific.severity
                db_sev = (v.get("database_specific") or {}).get("severity", "")
                if db_sev:
                    severity = db_sev.upper()

            summary = v.get("summary", v.get("details", "")[:200])

            # Extract fix version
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
        logger.warning(f"OSV query failed for {pkg_name}=={version}: {e}")

    osv_cache.set(cache_key, vulns)
    return vulns


# ════════════════════════════════════════════════════════════════════════════
# PYPI METADATA FETCH (Enhanced with error handling)
# ════════════════════════════════════════════════════════════════════════════

def fetch_pypi_metadata(pkg_name: str, version: str) -> Dict:
    """Fetch PyPI package metadata with error handling"""
    cache_key = f"{pkg_name}:{version}:meta"
    cached = pypi_cache.get(cache_key)
    if cached is not None:
        return cached

    def _fetch():
        url = f"https://pypi.org/pypi/{pkg_name}/{version}/json"
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        return resp.json().get("info", {})

    try:
        metadata = pypi_breaker.call(lambda: retry_with_backoff(_fetch))
        pypi_cache.set(cache_key, metadata)
        return metadata
    except Exception as e:
        logger.warning(f"PyPI metadata fetch failed for {pkg_name}: {e}")
        return {}


# ════════════════════════════════════════════════════════════════════════════
# CORE ANALYZER (Enhanced)
# ════════════════════════════════════════════════════════════════════════════

def analyze_package(pkg_name: str, version: str) -> PackageReport:
    """Analyze single package with all security checks"""
    start_time = time.time()
    
    logger.info(f"Analyzing: {pkg_name}=={version}")
    report = PackageReport(name=pkg_name, version=version)

    # 1. Vulnerability check (OSV)
    report.vulnerabilities = query_osv(pkg_name, version)

    # 2. PyPI metadata
    meta = fetch_pypi_metadata(pkg_name, version)
    if meta:
        report.license = meta.get("license") or "Unknown"
        report.deprecated = bool(
            (meta.get("description") or "").lower().count("deprecated") > 0 or
            (meta.get("keywords") or "").lower().count("deprecated") > 0 or
            meta.get("yanked", False)
        )
        report.maintainer_count = 1 if meta.get("author") else None

    # 3. Typosquat detection (enhanced)
    typosquat_results = check_typosquat_enhanced(pkg_name)
    all_suspects = (
        typosquat_results.get("levenshtein", []) +
        typosquat_results.get("homograph", []) +
        typosquat_results.get("squishing", [])
    )
    if all_suspects:
        report.typosquat_risk = True
        report.typosquat_candidates = list(set(all_suspects))

    # 4. Dependency confusion detection (NEW)
    confusion_risk = detect_dependency_confusion(pkg_name, version)
    if confusion_risk and confusion_risk.risk_level != "LOW":
        report.dependency_confusion_risk = confusion_risk

    # 5. Risk scoring
    report.risk_score, report.risk_label = compute_risk_score(report)

    report.analysis_time_ms = (time.time() - start_time) * 1000
    return report


def compute_risk_score(report: PackageReport) -> tuple[int, str]:
    """Calculate overall risk score"""
    score = 0

    # Vulnerabilities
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

    # Typosquat
    if report.typosquat_risk:
        score += 30

    # Deprecated
    if report.deprecated:
        score += 15

    # Dependency confusion
    if report.dependency_confusion_risk:
        if report.dependency_confusion_risk.risk_level == "CRITICAL":
            score += 40
        elif report.dependency_confusion_risk.risk_level == "HIGH":
            score += 25
        elif report.dependency_confusion_risk.risk_level == "MEDIUM":
            score += 10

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


def parse_requirements(req_file: str) -> List[tuple[str, str]]:
    """Parse requirements.txt file"""
    packages = []
    path = Path(req_file)
    if not path.exists():
        raise FileNotFoundError(f"Requirements file not found: {req_file}")

    with open(path) as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            line = re.split(r";", line)[0].strip()
            line = re.sub(r"\[.*?\]", "", line).strip()
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([^\s,]+)", line)
            if m:
                packages.append((m.group(1), m.group(2)))
            else:
                m2 = re.match(r"^([A-Za-z0-9_.\-]+)", line)
                if m2:
                    packages.append((m2.group(1), "latest"))
    return packages


def analyze_project_parallel(req_file: str, max_workers: int = 4) -> AnalysisResult:
    """Analyze project with parallel processing"""
    from datetime import datetime
    start = time.time()

    result = AnalysisResult(
        project_path=str(Path(req_file).resolve()),
        scan_timestamp=datetime.utcnow().isoformat() + "Z",
        parallel_workers=max_workers
    )

    packages = parse_requirements(req_file)
    logger.info(f"Found {len(packages)} packages. Starting parallel analysis with {max_workers} workers...")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(analyze_package, pkg_name, version): (pkg_name, version)
            for pkg_name, version in packages
        }

        for future in as_completed(futures):
            try:
                report = future.result()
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

            except Exception as e:
                pkg_name, version = futures[future]
                logger.error(f"Failed to analyze {pkg_name}=={version}: {e}")

    # Determine overall risk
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
    result.cache_hits = osv_cache.hits + pypi_cache.hits
    result.cache_misses = osv_cache.misses + pypi_cache.misses

    return result


# ════════════════════════════════════════════════════════════════════════════
# REPORT GENERATION (Enhanced)
# ════════════════════════════════════════════════════════════════════════════

def generate_json_report(result: AnalysisResult, output_path: str):
    """Generate JSON report"""
    def default(obj):
        if hasattr(obj, "__dict__"):
            return obj.__dict__
        return str(obj)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(asdict(result), f, ensure_ascii=False, indent=2, default=default)
    logger.info(f"JSON report saved: {output_path}")


def generate_text_report(result: AnalysisResult, output_path: str):
    """Generate human-readable text report"""
    lines = []
    SEP = "=" * 70

    lines.append(SEP)
    lines.append("  SUPPLYCHAIN GUARD v2.0 – SECURITY ANALYSIS")
    lines.append(SEP)
    lines.append(f"  Project      : {result.project_path}")
    lines.append(f"  Scan Time    : {result.scan_timestamp}")
    lines.append(f"  Duration     : {result.scan_duration_sec}s")
    lines.append(f"  Workers      : {result.parallel_workers}")
    lines.append(f"  Cache Hits   : {result.cache_hits}")
    lines.append(f"  Packages     : {len(result.packages)}")
    lines.append(f"  Vulnerabilities: {result.total_vulnerabilities}")
    lines.append(f"  CRITICAL:{result.critical_count} HIGH:{result.high_count} "
                 f"MEDIUM:{result.medium_count} LOW:{result.low_count}")
    lines.append(f"  Overall Risk : {result.overall_risk}")
    lines.append(SEP)

    for pkg in result.packages:
        lines.append(f"\n  📦 {pkg.name}=={pkg.version}")
        lines.append(f"     Risk: {pkg.risk_label} ({pkg.risk_score}/100)")
        lines.append(f"     Analysis Time: {pkg.analysis_time_ms:.0f}ms")

        if pkg.dependency_confusion_risk:
            lines.append(f"     ⚠ DEPENDENCY CONFUSION ({pkg.dependency_confusion_risk.risk_level})")
            lines.append(f"        {pkg.dependency_confusion_risk.details}")

        if pkg.typosquat_risk:
            lines.append(f"     ⚠ TYPOSQUAT RISK → {pkg.typosquat_candidates}")

        if pkg.vulnerabilities:
            lines.append(f"     Vulnerabilities ({len(pkg.vulnerabilities)}):")
            for v in pkg.vulnerabilities:
                cvss_str = f" [CVSS:{v.cvss_score}]" if v.cvss_score else ""
                lines.append(f"       • [{v.severity}]{cvss_str} {v.id}")
                lines.append(f"         {v.description[:100]}")
                if v.fix_version:
                    lines.append(f"         → Fix: >={v.fix_version}")

    lines.append(f"\n{SEP}")
    lines.append("  SCAN COMPLETE")
    lines.append(SEP)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    logger.info(f"Text report saved: {output_path}")


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="SupplyChainGuard v2.0 – Advanced Supply Chain Security Analyzer"
    )
    parser.add_argument("requirements", help="Path to requirements.txt")
    parser.add_argument("--output-dir", default="reports", help="Report output directory")
    parser.add_argument("--json", action="store_true", help="Generate JSON report")
    parser.add_argument("--workers", type=int, default=4, help="Number of parallel workers")
    parser.add_argument("--log-level", default="INFO", help="Logging level")
    args = parser.parse_args()

    logging.getLogger("SupplyChainGuard").setLevel(args.log_level)
    Path(args.output_dir).mkdir(parents=True, exist_ok=True)

    result = analyze_project_parallel(args.requirements, max_workers=args.workers)

    generate_text_report(result, f"{args.output_dir}/report.txt")
    if args.json:
        generate_json_report(result, f"{args.output_dir}/report.json")

    print(f"\n{'='*50}")
    print(f"  Overall Risk: {result.overall_risk}")
    print(f"  Total Vulnerabilities: {result.total_vulnerabilities}")
    print(f"  Scan Time: {result.scan_duration_sec}s")
    print(f"  Cache Efficiency: {result.cache_hits}/{result.cache_hits + result.cache_misses}")
    print(f"  Reports: {args.output_dir}/")
    print(f"{'='*50}\n")

    if result.critical_count > 0:
        sys.exit(2)
    elif result.total_vulnerabilities > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()