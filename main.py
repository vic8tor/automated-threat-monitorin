#!/usr/bin/env python3
"""Automated Threat Monitoring System (ATMS).

Sources:
1) Suricata eve.json (local JSON/JSONL log file).
2) VirusTotal IP address reputation API.

The response is simulated: this program does not change firewall rules.
Python 3.8+
"""
import argparse
import ipaddress
import json
import logging
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests

LOGGER = logging.getLogger("atms")


def setup_logging(log_path: str = "atms.log") -> None:
    """Configure console and file logging."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(log_path, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
        force=True,
    )


def load_config(config_path: str) -> Dict[str, Any]:
    """Load JSON configuration; return safe defaults if unavailable/broken."""
    defaults = {
        "logs_path": "suricata_logs.json",
        "event_threshold": 5,
        "risk_weights": {"frequency": 40, "virustotal": 60},
        "risk_thresholds": {"medium": 20, "high": 40, "critical": 70},
        "request_timeout": 10,
        "api_delay_seconds": 0.0,
        "report_format": "json",
        "report_dir": "reports",
        "graph_dir": "graphs",
        "log_path": "atms.log"
    }
    path = Path(config_path)
    if not path.exists():
        LOGGER.warning("Файл настроек %s не найден; используются значения по умолчанию.", path)
        return defaults
    try:
        with path.open("r", encoding="utf-8") as file:
            user_config = json.load(file)
        if not isinstance(user_config, dict):
            raise ValueError("Корень config.json должен быть JSON-объектом")
        merged = dict(defaults)
        merged.update(user_config)
        weights = merged.get("risk_weights", {})
        if not isinstance(weights, dict):
            raise ValueError("risk_weights должен быть объектом")
        merged["risk_weights"] = {
            "frequency": float(weights.get("frequency", 40)),
            "virustotal": float(weights.get("virustotal", 60))
        }
        if merged["risk_weights"]["frequency"] < 0 or merged["risk_weights"]["virustotal"] < 0:
            raise ValueError("Веса риска не могут быть отрицательными")
        if sum(merged["risk_weights"].values()) <= 0:
            raise ValueError("Сумма весов риска должна быть больше нуля")
        return merged
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        LOGGER.error("Не удалось прочитать настройки: %s. Используются значения по умолчанию.", exc)
        return defaults


def _read_json_or_jsonl(path: Path) -> List[Dict[str, Any]]:
    """Read either a JSON array/object or newline-delimited JSON."""
    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            # Suricata eve.json is commonly one JSON object per line.
            return [data]
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        raise ValueError("Ожидался JSON-массив или JSON-объект")
    except json.JSONDecodeError:
        records = []
        for line_number, line in enumerate(raw.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    records.append(item)
                else:
                    LOGGER.warning("Строка %s пропущена: ожидался JSON-объект.", line_number)
            except json.JSONDecodeError as exc:
                LOGGER.warning("Повреждённая строка логов %s пропущена: %s", line_number, exc)
        if not records:
            raise ValueError("Файл не содержит корректных JSON-событий")
        return records


def load_suricata_logs(log_path: str) -> pd.DataFrame:
    """Load Suricata events; support eve.json JSONL and JSON arrays."""
    path = Path(log_path)
    if not path.exists():
        LOGGER.error("Файл логов не найден: %s", path)
        return pd.DataFrame()
    try:
        records = _read_json_or_jsonl(path)
        if not records:
            LOGGER.warning("В файле логов нет событий.")
            return pd.DataFrame()
        df = pd.DataFrame(records)
        # Normalize Suricata's standard eve.json field names.
        if "src_ip" not in df.columns and "src" in df.columns:
            df["src_ip"] = df["src"]
        if "event_type" not in df.columns and "event_type" not in df.columns:
            df["event_type"] = df.get("event_type", "unknown")
        if "src_ip" not in df.columns:
            LOGGER.error("В логах отсутствует поле src_ip (или src).")
            return pd.DataFrame()
        df = df.dropna(subset=["src_ip"]).copy()
        df["src_ip"] = df["src_ip"].astype(str)
        df = df[df["src_ip"].map(_is_valid_ip)].copy()
        LOGGER.info("Загружено корректных событий Suricata: %d", len(df))
        return df
    except (OSError, UnicodeError, ValueError) as exc:
        LOGGER.error("Ошибка чтения логов %s: %s", path, exc)
        return pd.DataFrame()


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def check_ip_virustotal(
    ip: str,
    api_key: str,
    timeout: int = 10,
    session: Optional[requests.Session] = None
) -> Dict[str, Any]:
    """Return VirusTotal detections. No key/network failure is represented explicitly."""
    if not api_key:
        return {"available": False, "malicious": 0, "suspicious": 0, "status": "no_api_key"}
    if not _is_valid_ip(ip):
        return {"available": False, "malicious": 0, "suspicious": 0, "status": "invalid_ip"}

    url = "https://www.virustotal.com/api/v3/ip_addresses/" + ip
    headers = {"x-apikey": api_key}
    client = session or requests
    try:
        response = client.get(url, headers=headers, timeout=timeout)
        if response.status_code == 200:
            payload = response.json()
            stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "available": True,
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "status": "ok"
            }
        if response.status_code == 429:
            LOGGER.warning("VirusTotal вернул HTTP 429: превышен лимит запросов для %s.", ip)
            return {"available": False, "malicious": 0, "suspicious": 0, "status": "rate_limited"}
        if response.status_code == 404:
            LOGGER.info("VirusTotal не нашёл сведения об IP %s.", ip)
            return {"available": False, "malicious": 0, "suspicious": 0, "status": "not_found"}
        LOGGER.warning("VirusTotal вернул HTTP %s для %s.", response.status_code, ip)
        return {"available": False, "malicious": 0, "suspicious": 0, "status": "http_error"}
    except requests.exceptions.Timeout:
        LOGGER.warning("Тайм-аут при обращении к VirusTotal для %s.", ip)
        return {"available": False, "malicious": 0, "suspicious": 0, "status": "timeout"}
    except requests.exceptions.RequestException as exc:
        LOGGER.warning("Ошибка соединения с VirusTotal для %s: %s", ip, exc)
        return {"available": False, "malicious": 0, "suspicious": 0, "status": "connection_error"}
    except (ValueError, TypeError, AttributeError) as exc:
        LOGGER.warning("Некорректный ответ VirusTotal для %s: %s", ip, exc)
        return {"available": False, "malicious": 0, "suspicious": 0, "status": "bad_response"}


def calculate_risk_score(
    event_count: int,
    malicious: int,
    suspicious: int,
    event_threshold: int = 5,
    frequency_weight: float = 40,
    virustotal_weight: float = 60
) -> float:
    """Risk = frequency component + VirusTotal component, normalized to 0..100.

    Frequency component: min(event_count / (2 * event_threshold), 1) * frequency_weight.
    VT component: min((malicious + 0.5 * suspicious) / 10, 1) * virustotal_weight.
    """
    threshold = max(int(event_threshold), 1)
    total_weight = frequency_weight + virustotal_weight
    if total_weight <= 0:
        return 0.0
    frequency_part = min(max(event_count, 0) / (2.0 * threshold), 1.0) * frequency_weight
    vt_part = min((max(malicious, 0) + 0.5 * max(suspicious, 0)) / 10.0, 1.0) * virustotal_weight
    return round((frequency_part + vt_part) / total_weight * 100.0, 2)


def classify_risk(score: float, thresholds: Dict[str, float]) -> str:
    """Map numeric score to low/medium/high/critical."""
    if score >= float(thresholds.get("critical", 70)):
        return "critical"
    if score >= float(thresholds.get("high", 40)):
        return "high"
    if score >= float(thresholds.get("medium", 20)):
        return "medium"
    return "low"


def choose_response(level: str) -> str:
    """Select a safe, simulated response; never changes the real firewall."""
    if level == "critical":
        return "BLOCK_SIMULATED_AND_NOTIFY"
    if level == "high":
        return "NOTIFY"
    if level == "medium":
        return "LOG_EVENT"
    return "NO_ACTION"


def analyze_logs(
    df: pd.DataFrame,
    api_key: str = "",
    event_threshold: int = 5,
    risk_weights: Optional[Dict[str, float]] = None,
    risk_thresholds: Optional[Dict[str, float]] = None,
    timeout: int = 10,
    api_delay_seconds: float = 0.0,
    session: Optional[requests.Session] = None
) -> List[Dict[str, Any]]:
    """Correlate Suricata source IP frequency with VirusTotal IP reputation."""
    if df.empty:
        LOGGER.warning("Нет данных для анализа.")
        return []
    if "src_ip" not in df.columns:
        LOGGER.error("Невозможно выполнить анализ: нет колонки src_ip.")
        return []

    weights = risk_weights or {"frequency": 40, "virustotal": 60}
    thresholds = risk_thresholds or {"medium": 20, "high": 40, "critical": 70}
    counts = Counter(str(ip) for ip in df["src_ip"].dropna() if _is_valid_ip(str(ip)))
    results = []

    for index, (ip, count) in enumerate(counts.items()):
        vt = check_ip_virustotal(ip, api_key, timeout=timeout, session=session)
        score = calculate_risk_score(
            count, vt["malicious"], vt["suspicious"], event_threshold,
            float(weights.get("frequency", 40)),
            float(weights.get("virustotal", 60))
        )
        level = classify_risk(score, thresholds)
        action = choose_response(level)

        if level == "critical":
            LOGGER.warning("[CRITICAL] %s: риск %.2f. ИМИТАЦИЯ БЛОКИРОВКИ и уведомления.", ip, score)
        elif level == "high":
            LOGGER.warning("[HIGH] %s: риск %.2f. Уведомление.", ip, score)
        elif level == "medium":
            LOGGER.info("[MEDIUM] %s: риск %.2f. Событие записано в журнал.", ip, score)
        else:
            LOGGER.info("[LOW] %s: риск %.2f. Действия не требуются.", ip, score)

        results.append({
            "ip_address": ip,
            "events_count": int(count),
            "virustotal_malicious": int(vt["malicious"]),
            "virustotal_suspicious": int(vt["suspicious"]),
            "virustotal_status": vt["status"],
            "risk_score": score,
            "risk_level": level,
            "action": action
        })
        if api_delay_seconds > 0 and index < len(counts) - 1 and api_key:
            time.sleep(api_delay_seconds)

    return results


def save_report(
    results: List[Dict[str, Any]],
    report_dir: str = "reports",
    report_format: str = "json"
) -> Path:
    """Save results as JSON or CSV."""
    output_dir = Path(report_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    fmt = report_format.lower()
    if fmt not in ("json", "csv"):
        raise ValueError("Формат отчёта должен быть json или csv")

    if fmt == "json":
        output_path = output_dir / "report.json"
        report = {
            "project": "Automated Threat Monitoring System",
            "sources": ["Suricata logs", "VirusTotal IP reputation API"],
            "total_ips_checked": len(results),
            "total_threats": sum(1 for item in results if item["risk_level"] != "low"),
            "results": results
        }
        with output_path.open("w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=4)
    else:
        output_path = output_dir / "report.csv"
        pd.DataFrame(results).to_csv(output_path, index=False, encoding="utf-8-sig")
    LOGGER.info("Отчёт сохранён: %s", output_path)
    return output_path


def create_graphs(
    results: List[Dict[str, Any]],
    graph_dir: str = "graphs"
) -> List[Path]:
    """Create event-count and risk-level distribution PNG charts."""
    output_dir = Path(graph_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if not results:
        LOGGER.warning("Нет результатов: графики не построены.")
        return []

    df = pd.DataFrame(results)
    created = []

    top = df.sort_values("events_count", ascending=False).head(5)
    plt.figure(figsize=(9, 5))
    plt.bar(top["ip_address"], top["events_count"])
    plt.title("Top 5 IP addresses by Suricata event count")
    plt.xlabel("IP address")
    plt.ylabel("Number of events")
    plt.xticks(rotation=35, ha="right")
    plt.tight_layout()
    path = output_dir / "threat_analysis.png"
    plt.savefig(path, dpi=150)
    plt.close()
    created.append(path)

    order = ["low", "medium", "high", "critical"]
    counts = df["risk_level"].value_counts().reindex(order, fill_value=0)
    plt.figure(figsize=(8, 5))
    plt.bar(counts.index, counts.values)
    plt.title("Threat distribution by risk level")
    plt.xlabel("Risk level")
    plt.ylabel("Number of IP addresses")
    plt.tight_layout()
    path = output_dir / "risk_distribution.png"
    plt.savefig(path, dpi=150)
    plt.close()
    created.append(path)

    for item in created:
        LOGGER.info("График сохранён: %s", item)
    return created


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Автоматизированный мониторинг и реагирование на угрозы."
    )
    parser.add_argument("--logs", help="Путь к логам Suricata (переопределяет config.json).")
    parser.add_argument("--config", default="config.json", help="Путь к JSON-файлу настроек.")
    parser.add_argument("--event-threshold", type=int, help="Порог числа событий от одного IP.")
    parser.add_argument("--report-format", choices=["json", "csv"], help="Формат отчёта.")
    parser.add_argument("--api-key", default=None, help="VirusTotal API key (лучше использовать VT_API_KEY).")
    parser.add_argument("--no-api", action="store_true", help="Не обращаться к VirusTotal (только для локального теста).")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    config = load_config(args.config)
    setup_logging(str(config.get("log_path", "atms.log")))

    log_path = args.logs or config["logs_path"]
    threshold = args.event_threshold if args.event_threshold is not None else int(config["event_threshold"])
    report_format = args.report_format or config["report_format"]
    api_key = "" if args.no_api else (args.api_key or os.getenv("VT_API_KEY", ""))

    if threshold < 1:
        LOGGER.error("Порог событий должен быть не меньше 1.")
        return 2
    if not api_key and not args.no_api:
        LOGGER.warning("VT_API_KEY не задан. Suricata будет обработана, но проверка VirusTotal недоступна.")

    logs = load_suricata_logs(log_path)
    results = analyze_logs(
        logs,
        api_key=api_key,
        event_threshold=threshold,
        risk_weights=config["risk_weights"],
        risk_thresholds=config["risk_thresholds"],
        timeout=int(config["request_timeout"]),
        api_delay_seconds=float(config["api_delay_seconds"])
    )

    try:
        save_report(results, config["report_dir"], report_format)
    except (OSError, ValueError) as exc:
        LOGGER.error("Не удалось сохранить отчёт: %s", exc)
        return 1

    create_graphs(results, config["graph_dir"])
    LOGGER.info("Мониторинг завершён. IP обработано: %d; угроз (средний риск и выше): %d.",
                len(results), sum(1 for item in results if item["risk_level"] != "low"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
