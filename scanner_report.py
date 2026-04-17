# АО "Эшелон Технологии"
import argparse
import builtins
import csv
import datetime as dt
import html
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
import webbrowser
import zipfile
import tempfile
from collections import Counter, defaultdict
from email.parser import BytesParser
from email.policy import default as email_policy_default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple, Iterable, Set

from scanner_api import (
    ScannerApiAuthError,
    ScannerApiConnectionError,
    ScannerApiConnectionSettings,
    ScannerApiError,
    create_api_client,
)
from scanner_api_models import ProjectInfo, TaskInfo, TaskLaunchInfo
from scanner_api_normalizers import (
    current_snapshots_to_report_rows,
    diff_snapshots_to_report_rows,
)


VULN_MARKER_COLUMNS = {"VulnerabilityCount", "Severity", "Name"}
PASS_MARKER_COLUMNS = {"Сервис", "Пароль", "Логин"}
AUDIT_MARKER_COLUMNS = {"FailureMessages", "Result", "Group"}


def sniff_dialect(path: str) -> csv.Dialect:
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        sample = f.read(4096)
        f.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=";,")
        except csv.Error:
            # Fallback: comma
            dialect = csv.get_dialect("excel")
        return dialect


def read_csv_dicts(path: str) -> Tuple[List[Dict[str, str]], List[str]]:
    dialect = sniff_dialect(path)
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, dialect=dialect)
        rows = list(reader)
        fieldnames = reader.fieldnames or []
    return rows, fieldnames


def classify_csv(path: str) -> str:
    rows, headers = read_csv_dicts(path)
    header_set = set(headers)

    if VULN_MARKER_COLUMNS.issubset(header_set):
        return "vuln"
    if PASS_MARKER_COLUMNS.issubset(header_set):
        return "pass"
    if AUDIT_MARKER_COLUMNS.issubset(header_set):
        return "audit"
    return "unknown"


def get_asset_info(row: Dict[str, str]) -> Dict[str, str]:
    """Извлекает информацию об активе из строки данных."""
    asset_info = {
        'ip': '',
        'hostname': '',
        'fqdn': '',
        'asset_name': '',
        'display_name': ''
    }
    
    # Получаем IP
    for key in ("ip", "IP", "ip_address", "IPAddress"):
        if key in row and row[key] and row[key].strip():
            asset_info['ip'] = row[key].strip()
            break
    
    # Получаем hostname
    for key in ("hostname", "Имя хоста", "Hostname", "имя_хоста"):
        if key in row and row[key] and row[key].strip():
            asset_info['hostname'] = row[key].strip()
            break
    
    # Получаем FQDN
    for key in ("fqdn", "FQDN", "dns_name", "DNSName"):
        if key in row and row[key] and row[key].strip():
            asset_info['fqdn'] = row[key].strip()
            break
    
    # Получаем название актива
    for key in ("assetName", "AssetName", "asset_name", "Имя актива", "Название"):
        if key in row and row[key] and row[key].strip():
            asset_info['asset_name'] = row[key].strip()
            break
    
    # Если название актива отсутствует, используем hostname
    if not asset_info['asset_name'] and asset_info['hostname']:
        asset_info['asset_name'] = asset_info['hostname']
    
    # Формируем отображаемое имя по новым правилам
    display_parts = []
    
    # Если есть название актива
    if asset_info['asset_name']:
        display_parts.append(asset_info['asset_name'])
        # Добавляем FQDN в скобках, если есть и он отличается от названия
        if asset_info['fqdn'] and asset_info['fqdn'] != asset_info['asset_name']:
            display_parts[0] = f"{display_parts[0]} ({asset_info['fqdn']})"
        # Если нет FQDN, но есть IP, добавляем IP в скобках
        elif not asset_info['fqdn'] and asset_info['ip'] and asset_info['ip'] != asset_info['asset_name']:
            display_parts[0] = f"{display_parts[0]} ({asset_info['ip']})"
    else:
        # Нет названия актива
        if asset_info['fqdn']:
            display_parts.append(asset_info['fqdn'])
        elif asset_info['ip']:
            display_parts.append(asset_info['ip'])
        elif asset_info['hostname']:
            display_parts.append(asset_info['hostname'])
    
    asset_info['display_name'] = display_parts[0] if display_parts else "UNKNOWN_ASSET"
    
    return asset_info


def normalize_ip(row: Dict[str, str]) -> str:
    """Возвращает уникальный идентификатор актива для группировки."""
    asset_info = get_asset_info(row)
    
    # Используем IP как первичный идентификатор, если есть
    if asset_info['ip'] and asset_info['ip'] not in ['0.0.0.0', '127.0.0.1', 'localhost']:
        return asset_info['ip']
    
    # Если IP нет или он невалидный, используем FQDN
    if asset_info['fqdn']:
        return asset_info['fqdn']
    
    # Если нет FQDN, используем hostname
    if asset_info['hostname']:
        return asset_info['hostname']
    
    # Если нет hostname, используем название актива
    if asset_info['asset_name']:
        return asset_info['asset_name']
    
    return "UNKNOWN_ASSET"


def extract_zip_contents(zip_path: str) -> List[Tuple[str, bytes]]:
    """Извлечь содержимое CSV файлов из ZIP архива."""
    csv_contents = []
    
    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            # Получаем список всех файлов в архиве
            file_list = zip_ref.namelist()
            
            # Ищем CSV файлы в папках asset-vuln
            for file_name in file_list:
                if file_name.lower().endswith('.csv'):
                    # Проверяем, находится ли файл в папке asset-vuln
                    if 'asset-vuln' in file_name.lower():
                        try:
                            # Читаем содержимое файла
                            with zip_ref.open(file_name, 'r') as csv_file:
                                content = csv_file.read()
                                csv_contents.append((file_name, content))
                        except Exception as e:
                            print(f"Ошибка при чтении файла {file_name} из архива {zip_path}: {e}")
            
            # Если не нашли CSV в asset-vuln, берем все CSV файлы
            if not csv_contents:
                for file_name in file_list:
                    if file_name.lower().endswith('.csv'):
                        try:
                            with zip_ref.open(file_name, 'r') as csv_file:
                                content = csv_file.read()
                                csv_contents.append((file_name, content))
                        except Exception as e:
                            print(f"Ошибка при чтении файла {file_name} из архива {zip_path}: {e}")
    
    except zipfile.BadZipFile:
        print(f"Ошибка: файл {zip_path} не является корректным ZIP архивом", file=sys.stderr)
    except Exception as e:
        print(f"Ошибка при обработке архива {zip_path}: {e}", file=sys.stderr)
    
    return csv_contents


def load_vuln_data_from_path(path: str) -> List[Dict[str, str]]:
    """Загрузить данные об уязвимостях из файла или ZIP архива."""
    if path.lower().endswith('.zip'):
        print(f"Загрузка данных об уязвимостях из ZIP архива: {path}")
        csv_contents = extract_zip_contents(path)
        
        if not csv_contents:
            print(f"  В архиве не найдено CSV файлов")
            return []
        
        print(f"  Найдено {len(csv_contents)} CSV файлов в архиве")
        
        all_vuln_rows = []
        for file_name, content in csv_contents:
            try:
                # Создаем временный файл для обработки CSV
                with tempfile.NamedTemporaryFile(mode='wb', suffix='.csv', delete=False) as temp_file:
                    temp_file.write(content)
                    temp_file_path = temp_file.name
                
                # Обрабатываем временный файл
                rows, _ = read_csv_dicts(temp_file_path)
                
                # Проверяем, что это действительно файл с уязвимостями
                if rows:
                    # Проверяем наличие обязательных колонок в первой строке
                    first_row = rows[0]
                    has_vuln_columns = any(key in first_row for key in VULN_MARKER_COLUMNS)
                    
                    if has_vuln_columns:
                        for r in rows:
                            r["_source_file"] = f"{os.path.basename(path)}/{os.path.basename(file_name)}"
                        all_vuln_rows.extend(rows)
                        print(f"    Загружено {len(rows)} записей из {os.path.basename(file_name)}")
                    else:
                        print(f"    Файл {os.path.basename(file_name)} не содержит данных об уязвимостях")
                
                # Удаляем временный файл
                os.unlink(temp_file_path)
                
            except Exception as e:
                print(f"  Ошибка при обработке файла {file_name}: {e}")
        
        # Удаляем дубликаты
        def remove_duplicates(rows: List[Dict[str, str]], key_fields: List[str]) -> List[Dict[str, str]]:
            seen = set()
            unique_rows = []
            
            for row in rows:
                # Создаем ключ для идентификации дубликатов
                key_parts = []
                for field in key_fields:
                    value = row.get(field, "")
                    # Нормализуем значения для сравнения
                    if isinstance(value, str):
                        value = value.strip().lower()
                    key_parts.append(str(value))
                
                key = "|".join(key_parts)
                
                if key not in seen:
                    seen.add(key)
                    unique_rows.append(row)
            
            return unique_rows
        
        if all_vuln_rows:
            vuln_key_fields = ["ip", "IP", "hostname", "Name", "Severity", "DetectedAt"]
            original_count = len(all_vuln_rows)
            all_vuln_rows = remove_duplicates(all_vuln_rows, vuln_key_fields)
            removed = original_count - len(all_vuln_rows)
            if removed > 0:
                print(f"  Удалено {removed} дубликатов уязвимостей")
        
        print(f"  Итого загружено: {len(all_vuln_rows)} уникальных записей об уязвимостях")
        return all_vuln_rows
    
    else:  # Обычный CSV файл
        print(f"Загрузка данных об уязвимостях из CSV файла: {path}")
        try:
            rows, _ = read_csv_dicts(path)
            
            # Проверяем, что это действительно файл с уязвимостями
            if not rows:
                print(f"  Файл пуст или не содержит данных")
                return []
            
            # Проверяем наличие обязательных колонок
            first_row = rows[0]
            has_vuln_columns = any(key in first_row for key in VULN_MARKER_COLUMNS)
            
            if not has_vuln_columns:
                print(f"  Файл не содержит данных об уязвимостях")
                return []
            
            for r in rows:
                r["_source_file"] = os.path.basename(path)
            
            print(f"  Загружено {len(rows)} записей об уязвимостях")
            return rows
            
        except Exception as e:
            print(f"Ошибка при загрузке файла {path}: {e}")
            return []


def load_all(inputs: Iterable[str]):
    vuln_rows: List[Dict[str, str]] = []
    pass_rows: List[Dict[str, str]] = []
    audit_rows: List[Dict[str, str]] = []

    resolved_files: List[str] = []

    for inp in inputs:
        if os.path.isdir(inp):
            for name in os.listdir(inp):
                full_path = os.path.join(inp, name)
                if os.path.isfile(full_path) and (name.lower().endswith('.csv') or name.lower().endswith('.zip')):
                    resolved_files.append(full_path)
        elif os.path.isfile(inp) and (inp.lower().endswith('.csv') or inp.lower().endswith('.zip')):
            resolved_files.append(inp)
        else:
            print(f"Предупреждение: {inp} не является CSV или ZIP файлом и будет пропущен.", file=sys.stderr)

    # Уникальные идентификаторы для предотвращения дублирования
    processed_files: Set[str] = set()
    
    for path in resolved_files:
        print(f"Обработка: {path}")
        
        if path.lower().endswith('.zip'):
            # Обработка ZIP архива
            csv_contents = extract_zip_contents(path)
            
            if not csv_contents:
                print(f"  В архиве не найдено CSV файлов")
                continue
            
            print(f"  Найдено {len(csv_contents)} CSV файлов в архиве")
            
            for file_name, content in csv_contents:
                try:
                    # Создаем временный файл для обработки CSV
                    with tempfile.NamedTemporaryFile(mode='wb', suffix='.csv', delete=False) as temp_file:
                        temp_file.write(content)
                        temp_file_path = temp_file.name
                    
                    # Обрабатываем временный файл
                    kind = classify_csv(temp_file_path)
                    rows, _ = read_csv_dicts(temp_file_path)
                    
                    # Удаляем временный файл
                    os.unlink(temp_file_path)
                    
                    if kind == "vuln":
                        for r in rows:
                            r["_source_file"] = f"{os.path.basename(path)}/{os.path.basename(file_name)}"
                        vuln_rows.extend(rows)
                    elif kind == "pass":
                        for r in rows:
                            r["_source_file"] = f"{os.path.basename(path)}/{os.path.basename(file_name)}"
                        pass_rows.extend(rows)
                    elif kind == "audit":
                        for r in rows:
                            r["_source_file"] = f"{os.path.basename(path)}/{os.path.basename(file_name)}"
                        audit_rows.extend(rows)
                    else:
                        print(f"  Файл {os.path.basename(file_name)} не распознан по формату")
                    
                    processed_files.add(file_name)
                    
                except Exception as e:
                    print(f"  Ошибка при обработке файла {file_name}: {e}")
        
        else:  # Обычный CSV файл
            try:
                # Проверяем, не обрабатывали ли мы уже этот файл из архива
                file_key = os.path.basename(path)
                if file_key in processed_files:
                    print(f"  Файл уже был обработан из архива, пропускаем")
                    continue
                    
                kind = classify_csv(path)
                rows, _ = read_csv_dicts(path)

                if kind == "vuln":
                    for r in rows:
                        r["_source_file"] = os.path.basename(path)
                    vuln_rows.extend(rows)
                elif kind == "pass":
                    for r in rows:
                        r["_source_file"] = os.path.basename(path)
                    pass_rows.extend(rows)
                elif kind == "audit":
                    for r in rows:
                        r["_source_file"] = os.path.basename(path)
                    audit_rows.extend(rows)
                else:
                    print(f"  Файл не распознан по формату")
                
                processed_files.add(file_key)
            
            except Exception as e:
                print(f"Ошибка при обработке файла {path}: {e}")

    # Удаляем дубликаты на основе ключевых полей
    def remove_duplicates(rows: List[Dict[str, str]], key_fields: List[str]) -> List[Dict[str, str]]:
        seen = set()
        unique_rows = []
        
        for row in rows:
            # Создаем ключ для идентификации дубликатов
            key_parts = []
            for field in key_fields:
                value = row.get(field, "")
                # Нормализуем значения для сравнения
                if isinstance(value, str):
                    value = value.strip().lower()
                key_parts.append(str(value))
            
            key = "|".join(key_parts)
            
            if key not in seen:
                seen.add(key)
                unique_rows.append(row)
        
        return unique_rows

    # Удаляем дубликаты для каждого типа данных
    if vuln_rows:
        vuln_key_fields = ["ip", "IP", "hostname", "Name", "Severity", "DetectedAt"]
        original_count = len(vuln_rows)
        vuln_rows = remove_duplicates(vuln_rows, vuln_key_fields)
        removed = original_count - len(vuln_rows)
        if removed > 0:
            print(f"  Удалено {removed} дубликатов уязвимостей")

    if pass_rows:
        pass_key_fields = ["ip", "IP", "hostname", "Сервис", "Логин", "Пароль"]
        original_count = len(pass_rows)
        pass_rows = remove_duplicates(pass_rows, pass_key_fields)
        removed = original_count - len(pass_rows)
        if removed > 0:
            print(f"  Удалено {removed} дубликатов паролей")

    if audit_rows:
        audit_key_fields = ["ip", "IP", "hostname", "Name", "Group", "Result"]
        original_count = len(audit_rows)
        audit_rows = remove_duplicates(audit_rows, audit_key_fields)
        removed = original_count - len(audit_rows)
        if removed > 0:
            print(f"  Удалено {removed} дубликатов аудита")

    print(f"\nИтоговые данные:")
    print(f"  Уязвимости: {len(vuln_rows)} уникальных записей")
    print(f"  Пароли: {len(pass_rows)} уникальных записей")
    print(f"  Аудит: {len(audit_rows)} уникальных записей")
    
    return vuln_rows, pass_rows, audit_rows


def severity_rank(severity: str) -> int:
    ranks = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "info": 1,
    }
    return ranks.get((severity or "").strip().lower(), 0)


def parse_cvss_score(value) -> float:
    if value is None:
        return -1.0
    try:
        text = str(value).strip().replace(",", ".")
        if not text:
            return -1.0
        return float(text)
    except (TypeError, ValueError):
        return -1.0


def summarize_vulns(vuln_rows: List[Dict[str, str]]):
    by_asset: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    asset_info_map: Dict[str, Dict[str, str]] = {}
    sev_counter: Counter = Counter()
    cve_counter: Counter = Counter()
    cve_stats: Dict[str, Dict[str, object]] = {}

    for r in vuln_rows:
        asset_id = normalize_ip(r)
        by_asset[asset_id].append(r)
        
        # Сохраняем информацию об активе
        if asset_id not in asset_info_map:
            asset_info_map[asset_id] = get_asset_info(r)
        
        sev = (r.get("Severity") or "").lower()
        if sev:
            sev_counter[sev] += 1
        name = r.get("Name") or ""
        if name:
            cve_counter[name] += 1
            stat = cve_stats.setdefault(
                name,
                {
                    "name": name,
                    "count": 0,
                    "severity": "",
                    "severity_rank": 0,
                    "max_cvss3": -1.0,
                    "max_cvss2": -1.0,
                    "max_cvss": -1.0,
                },
            )
            stat["count"] = int(stat["count"]) + 1

            current_rank = severity_rank(sev)
            if current_rank > int(stat["severity_rank"]):
                stat["severity"] = sev
                stat["severity_rank"] = current_rank

            cvss3 = parse_cvss_score(r.get("CVSSv3Score"))
            cvss2 = parse_cvss_score(r.get("CVSSv2Score"))
            if cvss3 > float(stat["max_cvss3"]):
                stat["max_cvss3"] = cvss3
            if cvss2 > float(stat["max_cvss2"]):
                stat["max_cvss2"] = cvss2

            stat["max_cvss"] = max(float(stat["max_cvss3"]), float(stat["max_cvss2"]))

    top_cves = sorted(
        cve_stats.values(),
        key=lambda item: (
            -int(item["count"]),
            -int(item["severity_rank"]),
            -float(item["max_cvss"]),
            str(item["name"]).lower(),
        ),
    )[:20]

    all_cves = sorted(
        cve_stats.values(),
        key=lambda item: (
            -int(item["severity_rank"]),
            -float(item["max_cvss"]),
            -int(item["count"]),
            str(item["name"]).lower(),
        ),
    )

    return {
        "total": len(vuln_rows),
        "assets": len(by_asset),
        "by_asset": by_asset,
        "asset_info": asset_info_map,
        "severity_counts": sev_counter,
        "all_cves": all_cves,
        "top_cves": top_cves,
    }


def summarize_passwords(pass_rows: List[Dict[str, str]]):
    by_asset: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    asset_info_map: Dict[str, Dict[str, str]] = {}
    with_password: Dict[str, int] = Counter()

    for r in pass_rows:
        asset_id = normalize_ip(r)
        by_asset[asset_id].append(r)
        
        # Сохраняем информацию об активе
        if asset_id not in asset_info_map:
            asset_info_map[asset_id] = get_asset_info(r)
        
        pwd = r.get("Пароль") or r.get("Password") or ""
        if pwd.strip():
            with_password[asset_id] += 1

    total_accounts = len(pass_rows)
    assets_with_passwords = len(with_password)

    return {
        "total_accounts": total_accounts,
        "assets": len(by_asset),
        "by_asset": by_asset,
        "asset_info": asset_info_map,
        "assets_with_passwords": assets_with_passwords,
        "with_password": with_password,
    }

 ##################
### #################
##                 ###      #########
###                 ##      ###########                                                             
############        ##              ###  ##    ##    ##   #######      ###      ########   ##     ##
           ##       ##               ### ##    ##    ##  #########    #####    ##########  ##     ##
            ##      ##      ############ ##    ##    ## ###     ###  ### ##   ###      ### ##     ##
###################                  ### ##    ##    ## ##########   ##   ##  ###      ### #########
            ##   ####               ###  ##    ##    ## ###         ##    ### ###      ### ##     ##
           ##      ###      ###########  ##############  ######### ###     ### ##########  ##     ##
 ############       ##      ########     ##############   ######## ##       ##  ########   ##     ## 
### ######          ##
##                  ##
#####################

def summarize_audit(audit_rows: List[Dict[str, str]]):
    by_asset: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    asset_info_map: Dict[str, Dict[str, str]] = {}
    per_asset_stats: Dict[str, Dict[str, int]] = {}

    for r in audit_rows:
        asset_id = normalize_ip(r)
        by_asset[asset_id].append(r)
        
        # Сохраняем информацию об активе
        if asset_id not in asset_info_map:
            asset_info_map[asset_id] = get_asset_info(r)

    for asset_id, rows in by_asset.items():
        passed = 0
        failed = 0
        for r in rows:
            res = normalize_audit_result(r.get("Result") or "")
            if res == "passed":
                passed += 1
            else:
                failed += 1
        total = passed + failed
        per_asset_stats[asset_id] = {
            "passed": passed,
            "failed": failed,
            "total": total,
        }

    return {
        "total_checks": len(audit_rows),
        "assets": len(by_asset),
        "by_asset": by_asset,
        "asset_info": asset_info_map,
        "per_asset": per_asset_stats,
    }


def fix_mojibake_text(value: str) -> str:
    text = str(value or "")
    fixed = text
    for _ in range(2):
        if not any(ch in fixed for ch in ("Ð", "Ñ", "Â")):
            break
        try:
            candidate = fixed.encode("latin1").decode("utf-8")
        except UnicodeError:
            break
        if candidate == fixed:
            break
        fixed = candidate
    return fixed


def normalize_audit_result(result: str) -> str:
    value = fix_mojibake_text(result).strip()
    lowered = value.lower()

    if lowered in {"passed", "пройдено"}:
        return "passed"
    if lowered in {"not_passed", "not passed", "не пройдено"}:
        return "not_passed"
    if lowered in {
        "not_reproducible",
        "non_reproducible",
        "not_reproduced",
        "невоспроизводимо",
        "не воспроизводимо",
    }:
        return "not_reproducible"
    return lowered or value


def build_audit_js_rows(audit_rows: List[Dict[str, str]]):
    audit_for_js = []
    for r in audit_rows:
        asset_id = normalize_ip(r)
        search_blob = " ".join(str(v) for v in r.values() if v is not None)
        audit_for_js.append(
            {
                "asset_id": asset_id,
                "asset_info": get_asset_info(r),
                "name": r.get("Name") or "",
                "group": r.get("Group") or "",
                "result": normalize_audit_result(r.get("Result") or ""),
                "failures": r.get("FailureMessages") or "",
                "file_creation_time": r.get("FileCreationTime") or "",
                "file_mod_time": r.get("FileModificationTime") or "",
                "source_file": r.get("_source_file", ""),
                "search_blob": search_blob,
            }
        )
    return audit_for_js


def audit_diff_state(before_row: Dict[str, str] | None, after_row: Dict[str, str] | None) -> str:
    before_result = normalize_audit_result((before_row or {}).get("Result") or "")
    after_result = normalize_audit_result((after_row or {}).get("Result") or "")
    before_failures = (before_row or {}).get("FailureMessages") or ""
    after_failures = (after_row or {}).get("FailureMessages") or ""

    if before_row and after_row:
        if before_result != after_result:
            if before_result != "passed" and after_result == "passed":
                return "became_passed"
            if before_result == "passed" and after_result != "passed":
                return "became_failed"
            return "changed"
        if str(before_failures) != str(after_failures):
            return "changed"
        return "same"
    if before_row:
        return "only_before"
    if after_row:
        return "only_after"
    return "same"


def audit_result_label(result: str) -> str:
    value = normalize_audit_result(result)
    if value == "passed":
        return "Пройдено"
    if value == "not_passed":
        return "Не пройдено"
    if value == "not_reproducible":
        return "Не воспроизводимо"
    return fix_mojibake_text(result) or "-"


def audit_result_class(result: str) -> str:
    value = normalize_audit_result(result)
    if value == "passed":
        return "audit-passed"
    if value == "not_passed":
        return "audit-failed"
    if value == "not_reproducible":
        return "audit-neutral"
    return "audit-neutral"


def audit_row_class(result: str) -> str:
    value = normalize_audit_result(result)
    if value == "passed":
        return "audit-row-passed"
    if value == "not_passed":
        return "audit-row-failed"
    if value == "not_reproducible":
        return "audit-row-neutral"
    return "audit-row-neutral"


def audit_state_label(state: str) -> str:
    mapping = {
        "same": "Без изменений",
        "changed": "Изменено",
        "became_passed": "Стало пройдено",
        "became_failed": "Стало не пройдено",
        "only_before": "Только в до",
        "only_after": "Только в после",
    }
    return mapping.get(state, state)


def is_good_cyrillic_char(ch: str) -> bool:
    code = ord(ch)
    return 0x0410 <= code <= 0x044F or code in (0x0401, 0x0451)


def is_suspicious_mojibake_char(ch: str) -> bool:
    code = ord(ch)
    return (
        0x2010 <= code <= 0x203A
        or 0x0400 <= code <= 0x040F
        or 0x0450 <= code <= 0x045F
        or ch in "ÐÑÃÂ"
    )


def mojibake_score(text: str) -> int:
    good = sum(1 for ch in text if is_good_cyrillic_char(ch))
    bad = sum(1 for ch in text if is_suspicious_mojibake_char(ch))
    return good - bad * 2


def decode_mojibake_bytes(text: str, source_encoding: str) -> str:
    payload = bytearray()
    for ch in text:
        code = ord(ch)
        if code <= 0xFF:
            payload.append(code)
            continue
        try:
            payload.extend(ch.encode(source_encoding))
        except UnicodeError as exc:
            raise UnicodeError(str(exc)) from exc
    return bytes(payload).decode("utf-8")


def has_mojibake_markers(text: str) -> bool:
    if any(ch in text for ch in ("Ð", "Ñ", "Ã", "Â")):
        return True

    allowed_ascii = set(" \t\r\n.,:;!?()[]{}\"'`~@#$%^&*_+=|/\\-")
    for index, ch in enumerate(text[:-1]):
        if ch not in ("Р", "С"):
            continue
        next_ch = text[index + 1]
        if is_good_cyrillic_char(next_ch):
            continue
        if next_ch.isascii() and (next_ch.isalnum() or next_ch in allowed_ascii):
            continue
        return True

    return False


def fix_mojibake_segment(text: str) -> str:
    if not text or not has_mojibake_markers(text):
        return text

    best = text
    best_score = mojibake_score(text)
    current = text

    for _ in range(2):
        changed = False
        for encoding in ("cp1251", "latin1"):
            try:
                candidate = decode_mojibake_bytes(current, encoding)
            except UnicodeError:
                continue
            candidate_score = mojibake_score(candidate)
            if candidate_score > best_score:
                best = candidate
                best_score = candidate_score
                current = candidate
                changed = True
        if not changed:
            break

    return best


def repair_generated_html_text(text: str) -> str:
    parts = re.split(r"(<[^>]+>)", text)
    for index in range(0, len(parts), 2):
        parts[index] = fix_mojibake_segment(parts[index])
    return "".join(parts)


def repair_cli_text(value):
    if not isinstance(value, str):
        return value

    def repair_cli_token(token: str) -> str:
        current = fix_mojibake_text(token)
        best = current
        best_score = mojibake_score(current)

        for _ in range(2):
            changed = False
            for encoding in ("cp1251", "latin1"):
                try:
                    candidate = decode_mojibake_bytes(best, encoding)
                except UnicodeError:
                    continue
                candidate_score = mojibake_score(candidate)
                if candidate_score > best_score or len(candidate) < len(best):
                    best = candidate
                    best_score = candidate_score
                    changed = True
            if not changed:
                break

        return best

    parts = re.split(r"(\s+)", value)
    repaired_parts = []
    for part in parts:
        if not part or part.isspace():
            repaired_parts.append(part)
            continue
        repaired_parts.append(repair_cli_token(part))
    return "".join(repaired_parts)


def print(*args, **kwargs):
    repaired_args = tuple(repair_cli_text(arg) for arg in args)
    return builtins.print(*repaired_args, **kwargs)


def input(prompt=""):
    return builtins.input(repair_cli_text(prompt))


def load_vuln_file(path: str) -> List[Dict[str, str]]:
    """Загрузить отдельный CSV-файл с уязвимостями (для дифф-отчёта)."""
    rows, headers = read_csv_dicts(path)
    header_set = set(headers or [])
    if not VULN_MARKER_COLUMNS.issubset(header_set):
        print(
            f"Предупреждение: файл {path} не похож на отчёт по уязвимостям (ожидались колонки {VULN_MARKER_COLUMNS}).",
            file=sys.stderr,
        )
        return []
    for r in rows:
        r["_source_file"] = os.path.basename(path)
    return rows


def load_audit_data_from_path(path: str) -> List[Dict[str, str]]:
    """Загрузить данные аудита из CSV-файла, ZIP-архива или директории."""
    _, _, audit_rows = load_all([path])
    return audit_rows


def runtime_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def reports_output_dir() -> str:
    out_dir = os.path.join(runtime_base_dir(), "generated_reports")
    os.makedirs(out_dir, exist_ok=True)
    return out_dir


def sanitize_report_stem(value: str, default: str = "report") -> str:
    stem = re.sub(r"[^0-9A-Za-zА-Яа-я._-]+", "_", (value or "").strip(), flags=re.UNICODE)
    stem = stem.strip("._-")
    return stem or default


def write_html_report(html_body: str, prefix: str = "report") -> str:
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    file_name = f"{sanitize_report_stem(prefix)}_{stamp}.html"
    out_path = os.path.join(reports_output_dir(), file_name)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(repair_generated_html_text(html_body))
    return out_path


def generate_full_report_from_paths(paths: Iterable[str], title: str = "Отчёт по результатам сканирования"):
    vuln_rows, pass_rows, audit_rows = load_all(paths)
    if not (vuln_rows or pass_rows or audit_rows):
        raise ValueError("Не удалось загрузить ни одного поддерживаемого CSV или ZIP файла.")

    vuln_summary = summarize_vulns(vuln_rows)
    pass_summary = summarize_passwords(pass_rows)
    audit_summary = summarize_audit(audit_rows)
    html_body = build_html_report(vuln_summary, pass_summary, audit_summary, title=title)
    stats = {
        "vulns": len(vuln_rows),
        "passwords": len(pass_rows),
        "audit": len(audit_rows),
        "assets": len(vuln_summary["by_asset"] or pass_summary["by_asset"] or audit_summary["by_asset"]),
    }
    return html_body, stats


def count_unique_assets(rows: List[Dict[str, str]]) -> int:
    return len({normalize_ip(row) for row in rows}) if rows else 0


def generate_diff_report_from_paths(
    before_paths: Iterable[str],
    after_paths: Iterable[str],
    audit_before_paths: Iterable[str] | None = None,
    audit_after_paths: Iterable[str] | None = None,
):
    before_rows, _, _ = load_all(before_paths)
    after_rows, _, _ = load_all(after_paths)

    if not before_rows:
        raise ValueError("Не удалось загрузить данные 'до' для уязвимостей.")
    if not after_rows:
        raise ValueError("Не удалось загрузить данные 'после' для уязвимостей.")

    audit_before_rows: List[Dict[str, str]] = []
    audit_after_rows: List[Dict[str, str]] = []

    if audit_before_paths:
        _, _, audit_before_rows = load_all(audit_before_paths)
    if audit_after_paths:
        _, _, audit_after_rows = load_all(audit_after_paths)

    html_body = build_vuln_diff_report_html(before_rows, after_rows, audit_before_rows, audit_after_rows)
    stats = {
        "before_assets": count_unique_assets(before_rows),
        "after_assets": count_unique_assets(after_rows),
        "before_vulns": len(before_rows),
        "after_vulns": len(after_rows),
        "audit_before": len(audit_before_rows),
        "audit_after": len(audit_after_rows),
    }
    return html_body, stats


def make_empty_api_state() -> Dict[str, Any]:
    return {
        "settings": None,
        "current_project": None,
        "projects": [],
        "tasks": [],
        "launches_by_task": {},
    }


def _form_value(fields: Dict[str, List[str]], name: str, default: str = "") -> str:
    values = fields.get(name) or []
    if not values:
        return default
    return values[0]


def _form_bool(fields: Dict[str, List[str]], name: str, default: bool = False) -> bool:
    values = fields.get(name)
    if values is None:
        return default
    value = (values[0] if values else "").strip().lower()
    return value in {"1", "true", "on", "yes"}


def _form_int(fields: Dict[str, List[str]], name: str, default: int) -> int:
    try:
        value = int((_form_value(fields, name, str(default)) or str(default)).strip())
    except ValueError:
        return default
    return value if value > 0 else default


def build_api_settings_from_fields(fields: Dict[str, List[str]]) -> ScannerApiConnectionSettings:
    return ScannerApiConnectionSettings(
        base_url=_form_value(fields, "base_url").strip(),
        auth_mode=_form_value(fields, "auth_mode", "basic").strip().lower(),
        username=_form_value(fields, "username").strip(),
        password=_form_value(fields, "password"),
        token=_form_value(fields, "token").strip(),
        verify_tls=_form_bool(fields, "verify_tls", default=False),
        timeout=_form_int(fields, "timeout", 30),
    )


def api_state_from_settings(settings: ScannerApiConnectionSettings) -> Dict[str, Any]:
    client = create_api_client(settings)
    settings.base_url = client.base_url
    current_project = client.get_current_project()
    projects = client.list_projects(limit=200)
    tasks = client.list_tasks(limit=100)
    launches_by_task: Dict[str, List[TaskLaunchInfo]] = {}
    for task in tasks[:25]:
        if task.task_id:
            try:
                launches_by_task[str(task.task_id)] = client.list_task_launches(task.task_id, limit=30)
            except ScannerApiError:
                launches_by_task[str(task.task_id)] = []

    return {
        "settings": settings,
        "current_project": current_project,
        "projects": projects,
        "tasks": tasks,
        "launches_by_task": launches_by_task,
    }


def ensure_api_settings(api_state: Dict[str, Any]) -> ScannerApiConnectionSettings:
    settings = api_state.get("settings")
    if not isinstance(settings, ScannerApiConnectionSettings):
        raise ValueError("Сначала подключитесь к Scanner-VS через API.")
    return settings


def build_api_source_label(
    settings: ScannerApiConnectionSettings,
    current_project: ProjectInfo | None,
    extra: str = "",
) -> str:
    project_label = ""
    if current_project is not None:
        project_label = current_project.name or f"project-{current_project.project_id}"
    parts = [f"API {settings.base_url}"]
    if project_label:
        parts.append(f"project={project_label}")
    if extra:
        parts.append(extra)
    return " | ".join(parts)


def generate_full_report_from_api_state(api_state: Dict[str, Any]):
    settings = ensure_api_settings(api_state)
    client = create_api_client(settings)
    current_project = client.get_current_project() or api_state.get("current_project")
    snapshots = client.fetch_current_asset_snapshots()
    if not snapshots:
        raise ValueError("Scanner-VS не вернул ни одного актива для текущего проекта.")

    source_label = build_api_source_label(settings, current_project, extra="current-state")
    vuln_rows, pass_rows, audit_rows = current_snapshots_to_report_rows(snapshots, source_label)

    if not (vuln_rows or audit_rows):
        raise ValueError("Из API не удалось получить данные об уязвимостях или аудите.")

    title = "Отчёт по текущему состоянию через API"
    if current_project is not None and current_project.name:
        title += f" - {current_project.name}"

    vuln_summary = summarize_vulns(vuln_rows)
    pass_summary = summarize_passwords(pass_rows)
    audit_summary = summarize_audit(audit_rows)
    html_body = build_html_report(vuln_summary, pass_summary, audit_summary, title=title)
    stats = {
        "assets": len(snapshots),
        "vulns": len(vuln_rows),
        "passwords": len(pass_rows),
        "audit": len(audit_rows),
    }
    return html_body, stats


def generate_diff_report_from_api_state(
    api_state: Dict[str, Any],
    task_id: int,
    before_launch_id: int,
    after_launch_id: int,
):
    settings = ensure_api_settings(api_state)
    client = create_api_client(settings)
    task = client.get_task(task_id)
    before_snapshots = client.fetch_task_launch_snapshots(task_id, before_launch_id)
    after_snapshots = client.fetch_task_launch_snapshots(task_id, after_launch_id)

    before_source = build_api_source_label(
        settings,
        api_state.get("current_project"),
        extra=f"task={task.name or task_id};launch={before_launch_id}",
    )
    after_source = build_api_source_label(
        settings,
        api_state.get("current_project"),
        extra=f"task={task.name or task_id};launch={after_launch_id}",
    )
    before_rows, after_rows, audit_before_rows, audit_after_rows = diff_snapshots_to_report_rows(
        before_snapshots,
        after_snapshots,
        before_source,
        after_source,
    )

    if not before_rows and not after_rows:
        raise ValueError("Для выбранной задачи и запусков API не вернул данных по уязвимостям.")

    title = (
        f"Дифф-отчёт по API: {task.name or f'task-{task_id}'} "
        f"({before_launch_id} -> {after_launch_id})"
    )
    html_body = build_vuln_diff_report_html(
        before_rows,
        after_rows,
        audit_before_rows,
        audit_after_rows,
        title=title,
    )
    stats = {
        "before_assets": count_unique_assets(before_rows),
        "after_assets": count_unique_assets(after_rows),
        "before_vulns": len(before_rows),
        "after_vulns": len(after_rows),
        "audit_before": len(audit_before_rows),
        "audit_after": len(audit_after_rows),
    }
    return html_body, stats


def parse_multipart_form_data(handler: BaseHTTPRequestHandler):
    content_type = handler.headers.get("Content-Type", "")
    content_length = int(handler.headers.get("Content-Length", "0") or "0")

    if "multipart/form-data" not in content_type:
        raise ValueError("Ожидалась форма загрузки файлов.")
    if content_length <= 0:
        raise ValueError("Форма не содержит данных.")

    payload = handler.rfile.read(content_length)
    raw_message = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + payload
    )
    message = BytesParser(policy=email_policy_default).parsebytes(raw_message)

    fields: Dict[str, List[str]] = defaultdict(list)
    files = []

    for part in message.iter_parts():
        if part.get_content_disposition() != "form-data":
            continue

        field_name = part.get_param("name", header="content-disposition") or ""
        file_name = part.get_filename()
        part_payload = part.get_payload(decode=True) or b""

        if file_name:
            files.append(
                {
                    "field_name": field_name,
                    "file_name": os.path.basename(file_name),
                    "content": part_payload,
                }
            )
            continue

        charset = part.get_content_charset() or "utf-8"
        fields[field_name].append(part_payload.decode(charset, errors="replace"))

    return fields, files


def save_uploaded_files(temp_dir: str, files, field_name: str) -> List[str]:
    saved_paths = []
    for item in files:
        if item["field_name"] != field_name or not item["file_name"]:
            continue
        source_name = item["file_name"]
        lower_name = source_name.lower()
        if not (lower_name.endswith(".csv") or lower_name.endswith(".zip")):
            continue
        temp_path = os.path.join(temp_dir, os.path.basename(source_name))
        with open(temp_path, "wb") as f:
            f.write(item["content"])
        saved_paths.append(temp_path)
    return saved_paths


def pick_available_port(host: str, preferred_port: int, attempts: int = 25) -> int:
    for port in range(preferred_port, preferred_port + attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
            except OSError:
                continue
            return port
    raise OSError(f"Не удалось найти свободный порт, начиная с {preferred_port}.")


def open_browser_async(url: str, delay: float = 0.8) -> None:
    def _open():
        time.sleep(delay)
        webbrowser.open(url)

    threading.Thread(target=_open, daemon=True).start()


def render_web_page(title: str, body: str) -> str:
    def esc(value: str) -> str:
        return html.escape(str(value))

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)}</title>
  <style>
    :root {{
      --bg: #09111f;
      --panel: rgba(10, 18, 32, 0.88);
      --panel-strong: rgba(11, 23, 42, 0.96);
      --line: rgba(124, 151, 192, 0.22);
      --text: #eef4ff;
      --muted: #9eb0ca;
      --accent: #7ce0b8;
      --accent-strong: #2bb58a;
      --danger: #ff8f8f;
      --shadow: 0 24px 80px rgba(0, 0, 0, 0.35);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      font-family: "Segoe UI", Tahoma, sans-serif;
      color: var(--text);
      background:
        radial-gradient(circle at top left, rgba(43, 181, 138, 0.18), transparent 28%),
        radial-gradient(circle at top right, rgba(71, 145, 255, 0.16), transparent 24%),
        linear-gradient(160deg, #08101c 0%, #0c1526 55%, #13233e 100%);
    }}
    a {{ color: var(--accent); }}
    .shell {{
      width: min(1120px, calc(100vw - 32px));
      margin: 24px auto;
      padding: 24px;
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 28px;
      box-shadow: var(--shadow);
      backdrop-filter: blur(16px);
    }}
    .hero {{
      display: grid;
      grid-template-columns: 1.4fr 0.9fr;
      gap: 18px;
      align-items: stretch;
    }}
    .hero-card, .info-card {{
      background: var(--panel-strong);
      border: 1px solid var(--line);
      border-radius: 22px;
      padding: 22px;
    }}
    h1, h2, h3, p {{ margin-top: 0; }}
    h1 {{ font-size: clamp(28px, 4vw, 44px); line-height: 1.05; margin-bottom: 12px; }}
    .lead {{ color: var(--muted); font-size: 16px; line-height: 1.55; }}
    .accent {{ color: var(--accent); }}
    .form-card {{
      margin-top: 18px;
      padding: 22px;
      border-radius: 22px;
      background: linear-gradient(180deg, rgba(15, 27, 49, 0.96), rgba(9, 18, 34, 0.94));
      border: 1px solid var(--line);
    }}
    .form-card.diff {{
      background: linear-gradient(180deg, rgba(28, 24, 49, 0.96), rgba(13, 15, 36, 0.94));
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 14px;
    }}
    .forms-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 18px;
      margin-top: 18px;
    }}
    label {{
      display: block;
      margin-bottom: 8px;
      color: var(--muted);
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }}
    input[type="text"], input[type="file"] {{
      width: 100%;
      border: 1px solid rgba(130, 158, 200, 0.28);
      border-radius: 16px;
      padding: 14px 16px;
      background: rgba(4, 10, 20, 0.7);
      color: var(--text);
    }}
    input[type="file"] {{
      min-height: 132px;
      padding: 18px;
      border-style: dashed;
    }}
    .actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      margin-top: 18px;
      align-items: center;
    }}
    .button {{
      border: 0;
      border-radius: 999px;
      padding: 14px 22px;
      font-size: 15px;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      background: linear-gradient(135deg, var(--accent), var(--accent-strong));
      color: #042114;
      font-weight: 700;
    }}
    .button.secondary {{
      background: rgba(124, 151, 192, 0.12);
      color: var(--text);
      border: 1px solid var(--line);
    }}
    .button.danger {{
      background: rgba(255, 143, 143, 0.14);
      color: #ffd7d7;
      border: 1px solid rgba(255, 143, 143, 0.25);
    }}
    .note, .badge {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 12px;
      border-radius: 999px;
      background: rgba(124, 151, 192, 0.1);
      color: var(--muted);
      font-size: 13px;
    }}
    .alert {{
      margin-bottom: 16px;
      padding: 14px 16px;
      border-radius: 16px;
      border: 1px solid rgba(255, 143, 143, 0.24);
      background: rgba(122, 32, 44, 0.22);
      color: #ffd5d5;
    }}
    .success {{
      margin-bottom: 16px;
      padding: 14px 16px;
      border-radius: 16px;
      border: 1px solid rgba(124, 224, 184, 0.22);
      background: rgba(29, 97, 72, 0.24);
      color: #d7ffee;
    }}
    .facts {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 12px;
      margin-top: 18px;
    }}
    .fact {{
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid rgba(124, 151, 192, 0.12);
      border-radius: 18px;
      padding: 16px;
    }}
    .fact strong {{
      display: block;
      font-size: 28px;
      margin-bottom: 6px;
    }}
    .fact span {{
      color: var(--muted);
    }}
    .viewer-toolbar {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 16px;
      padding: 16px;
      border-radius: 20px;
      background: var(--panel-strong);
      border: 1px solid var(--line);
    }}
    .viewer-toolbar .path {{
      color: var(--muted);
      word-break: break-word;
    }}
    .viewer-frame {{
      width: 100%;
      min-height: calc(100vh - 180px);
      border: 0;
      border-radius: 18px;
      background: white;
    }}
    .list {{
      margin: 0;
      padding-left: 18px;
      color: var(--muted);
      line-height: 1.6;
    }}
    .hint {{
      margin-top: 10px;
      color: var(--muted);
      font-size: 13px;
      line-height: 1.5;
    }}
    @media (max-width: 880px) {{
      .shell {{ padding: 16px; margin: 16px auto; }}
      .hero {{ grid-template-columns: 1fr; }}
      .viewer-toolbar {{ align-items: flex-start; }}
    }}
  </style>
</head>
<body>
  {body}
</body>
</html>"""


def render_web_home_page(
    error_message: str = "",
    success_message: str = "",
    api_state: Dict[str, Any] | None = None,
) -> str:
    api_state = api_state or make_empty_api_state()
    settings = api_state.get("settings")
    current_project = api_state.get("current_project")
    projects: List[ProjectInfo] = api_state.get("projects") or []
    tasks: List[TaskInfo] = api_state.get("tasks") or []
    launches_by_task: Dict[str, List[TaskLaunchInfo]] = api_state.get("launches_by_task") or {}

    alert_html = f'<div class="alert">{html.escape(error_message)}</div>' if error_message else ""
    success_html = f'<div class="success">{html.escape(success_message)}</div>' if success_message else ""

    def esc(value: object) -> str:
        return html.escape(str(value))

    def format_launch_label(launch: TaskLaunchInfo) -> str:
        finished = launch.finished_at or launch.updated_at or launch.created_at or "без времени"
        state = launch.state or "unknown"
        return f"Launch {launch.launch_id} - {state} - {finished}"

    launches_payload = {
        task_id: [
            {"id": launch.launch_id, "label": format_launch_label(launch)}
            for launch in launch_list
        ]
        for task_id, launch_list in launches_by_task.items()
    }
    launches_json = json.dumps(launches_payload, ensure_ascii=False)

    project_options = "".join(
        f'<option value="{project.project_id}"'
        f'{" selected" if current_project and project.project_id == current_project.project_id else ""}>'
        f'{esc(project.name or f"project-{project.project_id}")}'
        f"</option>"
        for project in projects
    )
    task_options = "".join(
        f'<option value="{task.task_id}">{esc(task.name or f"task-{task.task_id}")} '
        f'[{esc(task.task_type or "UNKNOWN")}]</option>'
        for task in tasks
    )

    api_connection_html = ""
    if settings is None:
        api_connection_html = f"""
      <section class="form-card">
        <span class="badge">API режим</span>
        <h3 style="margin-top:14px;">Подключение к Scanner-VS</h3>
        <form method="post" action="/api-connect" enctype="multipart/form-data">
          <div class="grid">
            <div>
              <label for="base_url">URL / IP Scanner-VS</label>
              <input id="base_url" name="base_url" type="text" placeholder="https://scanner.example.local" required>
              <div class="hint">Если указать только IP или hostname, по умолчанию будет использован `https://.../api/v1`.</div>
            </div>
            <div>
              <label for="auth_mode">Режим авторизации</label>
              <select id="auth_mode" name="auth_mode" onchange="syncAuthMode()">
                <option value="basic">Basic auth (логин/пароль)</option>
                <option value="token">Bearer token</option>
              </select>
            </div>
            <div data-auth-block="basic">
              <label for="username">Логин</label>
              <input id="username" name="username" type="text" placeholder="scanner-user">
            </div>
            <div data-auth-block="basic">
              <label for="password">Пароль</label>
              <input id="password" name="password" type="password" placeholder="••••••••">
            </div>
            <div data-auth-block="token" style="display:none;">
              <label for="token">Токен</label>
              <input id="token" name="token" type="password" placeholder="Bearer token">
              <div class="hint">Токен хранится только в памяти локального процесса и не записывается на диск.</div>
            </div>
            <div>
              <label for="timeout">Таймаут, сек</label>
              <input id="timeout" name="timeout" type="number" min="5" value="30">
            </div>
          </div>
          <div class="actions" style="align-items:center;">
            <label class="note" style="border:none; background:transparent; padding:0;">
              <input name="verify_tls" type="checkbox" value="1" checked style="margin-right:8px;">
              Проверять TLS сертификат
            </label>
            <button class="button" type="submit">Подключиться к Scanner-VS</button>
            <a class="button secondary" href="/shutdown">Завершить программу</a>
          </div>
          <div class="hint">Текущий MVP поддерживает консервативный auth-слой: `Basic` и `Bearer token`. Если у вашей инсталляции другая session-flow схема, её можно будет изолированно добавить позже.</div>
        </form>
      </section>
"""
    else:
        current_project_name = ""
        if isinstance(current_project, ProjectInfo):
            current_project_name = current_project.name or f"project-{current_project.project_id}"
        api_connection_html = f"""
      <section class="form-card">
        <span class="badge">API подключен</span>
        <h3 style="margin-top:14px;">Scanner-VS dashboard</h3>
        <div class="grid">
          <div>
            <label>Сервер</label>
            <div class="note" style="display:flex; justify-content:flex-start;">{esc(settings.base_url)}</div>
          </div>
          <div>
            <label>Авторизация</label>
            <div class="note" style="display:flex; justify-content:flex-start;">{esc(settings.auth_mode)}</div>
          </div>
          <div>
            <label>Текущий проект</label>
            <div class="note" style="display:flex; justify-content:flex-start;">{esc(current_project_name or "не определён")}</div>
          </div>
        </div>
        <div class="hint">Подключение хранится только в памяти локального web UI. Legacy file mode ниже остаётся доступен без отключения API.</div>
        <div class="actions">
          <form method="post" action="/api-refresh" enctype="multipart/form-data" style="margin:0;">
            <button class="button secondary" type="submit">Обновить проекты и задачи</button>
          </form>
          <form method="post" action="/api-disconnect" enctype="multipart/form-data" style="margin:0;">
            <button class="button secondary" type="submit">Отключиться</button>
          </form>
          <a class="button secondary" href="/shutdown">Завершить программу</a>
        </div>
      </section>

      <section class="form-card">
        <span class="badge">Проект</span>
        <h3 style="margin-top:14px;">Выбор текущего проекта</h3>
        <form method="post" action="/api-project" enctype="multipart/form-data">
          <div class="grid">
            <div>
              <label for="project_id">Текущий проект Scanner-VS</label>
              <select id="project_id" name="project_id" {"disabled" if not projects else ""}>
                {project_options if project_options else '<option value="">Проекты не найдены</option>'}
              </select>
            </div>
          </div>
          <div class="actions">
            <button class="button" type="submit" {"disabled" if not projects else ""}>Переключить проект</button>
          </div>
        </form>
      </section>

      <section class="forms-grid">
        <section class="form-card">
          <span class="badge">Current report</span>
          <h3 style="margin-top:14px;">Текущее состояние через API</h3>
          <form method="post" action="/generate-api-current" enctype="multipart/form-data">
            <div class="hint">Используются текущие asset/vulnerability/audit endpoints, а затем данные нормализуются в тот же pipeline HTML-отчёта, что и legacy file mode.</div>
            <div class="actions">
              <button class="button" type="submit">Сформировать current report</button>
            </div>
          </form>
        </section>

        <section class="form-card diff">
          <span class="badge">Diff scaffold</span>
          <h3 style="margin-top:14px;">Сравнение запусков задачи</h3>
          <form method="post" action="/generate-api-diff" enctype="multipart/form-data">
            <div class="grid">
              <div>
                <label for="api_task_id">Задача</label>
                <select id="api_task_id" name="task_id" onchange="syncTaskLaunches()" {"disabled" if not tasks else ""}>
                  {task_options if task_options else '<option value="">Задачи не найдены</option>'}
                </select>
              </div>
              <div>
                <label for="before_launch_id">Launch A</label>
                <select id="before_launch_id" name="before_launch_id"></select>
              </div>
              <div>
                <label for="after_launch_id">Launch B</label>
                <select id="after_launch_id" name="after_launch_id"></select>
              </div>
            </div>
            <div class="hint">На первом шаге diff идёт по task launch vulnerability endpoints. Это уже task-based сравнение, а audit diff через API можно нарастить следующим шагом без ломки текущего builder-а.</div>
            <div class="actions">
              <button class="button" type="submit" {"disabled" if not tasks else ""}>Сгенерировать diff report</button>
            </div>
          </form>
        </section>
      </section>
"""

    body = f"""
  <main class="shell">
    <section class="hero">
      <div class="hero-card">
        <span class="badge">Portable web-режим</span>
        <h1>Генератор <span class="accent">HTML-отчетов</span> Scanner-VS</h1>
        <p class="lead">
          Один и тот же локальный интерфейс теперь поддерживает два источника данных:
          прямое подключение к Scanner-VS по API и старый режим работы с `CSV`/`ZIP`.
          Выбираем режим, строим текущий или diff-отчёт и открываем готовый HTML в браузере.
        </p>
      </div>
      <aside class="info-card">
        <h3>Как это работает</h3>
        <ul class="list">
          <li>API mode использует текущий проект и read-only вызовы Scanner-VS.</li>
          <li>Files mode полностью сохраняет старую совместимость с `CSV` и `ZIP`.</li>
          <li>Готовые HTML сохраняются в папку `generated_reports` рядом со скриптом или `.exe`.</li>
          <li>Сервер работает только локально на `127.0.0.1`.</li>
        </ul>
      </aside>
    </section>

    {alert_html}
    {success_html}

    <section class="form-card" style="margin-bottom:18px;">
      <span class="badge">Источник данных</span>
      <h3 style="margin-top:14px;">Выберите режим работы</h3>
      <div class="actions">
        <button class="button" type="button" id="mode-api-btn" onclick="switchSourceMode('api')">API (Scanner-VS server)</button>
        <button class="button secondary" type="button" id="mode-files-btn" onclick="switchSourceMode('files')">Files (legacy CSV/ZIP mode)</button>
      </div>
    </section>

    <section id="source-mode-api">
      {api_connection_html}
    </section>

    <section id="source-mode-files" style="display:none;">
      <section class="forms-grid">
        <section class="form-card">
          <span class="badge">Legacy files</span>
          <h3 style="margin-top:14px;">Обычная генерация HTML</h3>
          <form method="post" action="/generate" enctype="multipart/form-data">
            <div class="grid">
              <div>
                <label for="inputs">Входные файлы</label>
                <input id="inputs" name="inputs" type="file" accept=".csv,.zip" multiple required>
                <div class="hint">Можно загрузить сразу несколько `CSV` и `ZIP`, как в терминальном режиме.</div>
              </div>
              <div>
                <label for="report_name">Префикс имени отчета</label>
                <input id="report_name" name="report_name" type="text" placeholder="report">
                <div class="hint">Если оставить пустым, будет использовано имя `report`.</div>
              </div>
            </div>
            <div class="actions">
              <button class="button" type="submit">Сгенерировать HTML-отчет</button>
              <span class="note">После генерации откроется страница просмотра отчета.</span>
            </div>
          </form>
        </section>

        <section class="form-card diff">
          <span class="badge">Legacy diff</span>
          <h3 style="margin-top:14px;">Сравнение “до / после”</h3>
          <form method="post" action="/generate-diff" enctype="multipart/form-data">
            <div class="grid">
              <div>
                <label for="before_inputs">Уязвимости до</label>
                <input id="before_inputs" name="before_inputs" type="file" accept=".csv,.zip" multiple required>
              </div>
              <div>
                <label for="after_inputs">Уязвимости после</label>
                <input id="after_inputs" name="after_inputs" type="file" accept=".csv,.zip" multiple required>
              </div>
              <div>
                <label for="audit_before_inputs">Аудит до</label>
                <input id="audit_before_inputs" name="audit_before_inputs" type="file" accept=".csv,.zip" multiple>
              </div>
              <div>
                <label for="audit_after_inputs">Аудит после</label>
                <input id="audit_after_inputs" name="audit_after_inputs" type="file" accept=".csv,.zip" multiple>
              </div>
              <div>
                <label for="diff_report_name">Префикс имени diff-отчета</label>
                <input id="diff_report_name" name="report_name" type="text" placeholder="report_vuln_diff">
              </div>
            </div>
            <div class="hint">
              Для diff нужны два набора уязвимостей: “до” и “после”. Аудит “до/после” можно прикладывать необязательно.
            </div>
            <div class="actions">
              <button class="button" type="submit">Сгенерировать diff-отчет</button>
            </div>
          </form>
        </section>
      </section>
    </section>
  </main>
  <script>
    const launchesByTask = {launches_json};

    function switchSourceMode(mode) {{
      const apiSection = document.getElementById('source-mode-api');
      const filesSection = document.getElementById('source-mode-files');
      const apiBtn = document.getElementById('mode-api-btn');
      const filesBtn = document.getElementById('mode-files-btn');
      const showApi = mode === 'api';

      if (apiSection) apiSection.style.display = showApi ? '' : 'none';
      if (filesSection) filesSection.style.display = showApi ? 'none' : '';
      if (apiBtn) apiBtn.className = showApi ? 'button' : 'button secondary';
      if (filesBtn) filesBtn.className = showApi ? 'button secondary' : 'button';
    }}

    function syncAuthMode() {{
      const select = document.getElementById('auth_mode');
      if (!select) return;
      const mode = select.value;
      document.querySelectorAll('[data-auth-block="basic"]').forEach((node) => {{
        node.style.display = mode === 'basic' ? '' : 'none';
      }});
      document.querySelectorAll('[data-auth-block="token"]').forEach((node) => {{
        node.style.display = mode === 'token' ? '' : 'none';
      }});
    }}

    function syncTaskLaunches() {{
      const taskSelect = document.getElementById('api_task_id');
      const beforeSelect = document.getElementById('before_launch_id');
      const afterSelect = document.getElementById('after_launch_id');
      if (!taskSelect || !beforeSelect || !afterSelect) return;

      const launches = launchesByTask[String(taskSelect.value)] || [];
      beforeSelect.innerHTML = '';
      afterSelect.innerHTML = '';

      if (!launches.length) {{
        beforeSelect.innerHTML = '<option value="">Нет запусков</option>';
        afterSelect.innerHTML = '<option value="">Нет запусков</option>';
        return;
      }}

      launches.forEach((launch, index) => {{
        const beforeOption = document.createElement('option');
        beforeOption.value = launch.id;
        beforeOption.textContent = launch.label;
        beforeSelect.appendChild(beforeOption);

        const afterOption = document.createElement('option');
        afterOption.value = launch.id;
        afterOption.textContent = launch.label;
        afterSelect.appendChild(afterOption);

        if (index === 0) {{
          afterOption.selected = true;
        }}
        if (index === Math.min(1, launches.length - 1)) {{
          beforeOption.selected = true;
        }}
      }});
    }}

    switchSourceMode('api');
    syncAuthMode();
    syncTaskLaunches();
  </script>
"""
    return render_web_page("Scanner Report Web", body)


def render_viewer_page(report_name: str, report_path: str, metadata: Dict[str, object] | None = None) -> str:
    metadata = metadata or {}
    report_url = f"/reports/{urllib.parse.quote(report_name)}"
    download_url = f"/reports-download/{urllib.parse.quote(report_name)}"
    report_title = str(metadata.get("title") or "Отчет готов")
    stats_cards = metadata.get("stats_cards") or [
        {"value": 0, "label": "данных"}
    ]
    facts_html = "".join(
        f'<div class="fact"><strong>{html.escape(str(card.get("value", "")))}</strong><span>{html.escape(str(card.get("label", "")))}</span></div>'
        for card in stats_cards
    )
    body = f"""
  <main class="shell">
    <div class="viewer-toolbar">
      <div>
        <h2 style="margin-bottom:8px;">{html.escape(report_title)}</h2>
        <div class="path">{html.escape(report_path)}</div>
      </div>
      <div class="actions" style="margin-top:0;">
        <a class="button" href="/">Новый отчет</a>
        <a class="button secondary" href="{report_url}" target="_blank" rel="noopener noreferrer">Открыть чистый HTML</a>
        <a class="button secondary" href="{download_url}">Скачать HTML-файл</a>
        <a class="button danger" href="/shutdown">Завершить программу</a>
      </div>
    </div>

    <div class="facts">{facts_html}</div>

    <iframe class="viewer-frame" src="{report_url}" title="HTML report"></iframe>
  </main>
"""
    return render_web_page("Просмотр отчета", body)


def render_shutdown_page() -> str:
    body = """
  <main class="shell">
    <section class="hero-card">
      <span class="badge">Локальный сервер остановлен</span>
      <h1>Программу можно закрывать</h1>
      <p class="lead">
        Локальный веб-сервер завершает работу. Эту вкладку можно закрыть.
        Для нового запуска просто откройте `.exe` или снова выполните `python scanner_report.py --web`.
      </p>
    </section>
  </main>
"""
    return render_web_page("Завершение работы", body)


class ScannerReportWebServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, handler_class, idle_timeout: int = 1800):
        super().__init__(server_address, handler_class)
        self.idle_timeout = idle_timeout
        self.last_activity = time.time()
        self.generated_reports_meta: Dict[str, Dict[str, object]] = {}
        self.api_state: Dict[str, Any] = make_empty_api_state()

    def touch(self) -> None:
        self.last_activity = time.time()


class ScannerReportWebHandler(BaseHTTPRequestHandler):
    server_version = "ScannerReportWeb/1.0"

    def log_message(self, format, *args):
        print(f"[WEB] {self.address_string()} - {format % args}")

    def _render_home(self, error_message: str = "", success_message: str = "") -> str:
        return render_web_home_page(
            error_message=error_message,
            success_message=success_message,
            api_state=self.server.api_state,
        )

    def _send_html(self, html_text: str, status: int = 200) -> None:
        payload = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _redirect(self, location: str, status: int = 303) -> None:
        self.send_response(status)
        self.send_header("Location", location)
        self.end_headers()

    def _send_file(self, path: str, content_type: str = "text/html; charset=utf-8", download_name: str = "") -> None:
        with open(path, "rb") as f:
            payload = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if download_name:
            quoted_name = urllib.parse.quote(download_name)
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quoted_name}")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _safe_report_path(self, report_name: str) -> str:
        safe_name = os.path.basename(urllib.parse.unquote(report_name))
        report_path = os.path.join(reports_output_dir(), safe_name)
        if not os.path.isfile(report_path):
            raise FileNotFoundError(safe_name)
        return report_path

    def do_GET(self):
        self.server.touch()
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/":
            self._send_html(self._render_home())
            return

        if path.startswith("/viewer/"):
            report_name = path[len("/viewer/") :]
            try:
                report_path = self._safe_report_path(report_name)
            except FileNotFoundError:
                self._send_html(self._render_home(error_message="Отчет не найден или уже удален."), status=404)
                return

            metadata = self.server.generated_reports_meta.get(os.path.basename(report_path), {})
            self._send_html(render_viewer_page(os.path.basename(report_path), report_path, metadata))
            return

        if path.startswith("/reports/"):
            report_name = path[len("/reports/") :]
            try:
                report_path = self._safe_report_path(report_name)
            except FileNotFoundError:
                self._send_html(self._render_home(error_message="Файл отчета не найден."), status=404)
                return

            self._send_file(report_path)
            return

        if path.startswith("/reports-download/"):
            report_name = path[len("/reports-download/") :]
            try:
                report_path = self._safe_report_path(report_name)
            except FileNotFoundError:
                self._send_html(self._render_home(error_message="Файл отчета для скачивания не найден."), status=404)
                return

            self._send_file(report_path, download_name=os.path.basename(report_path))
            return

        if path == "/shutdown":
            self._send_html(render_shutdown_page())
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return

        self._send_html(self._render_home(error_message="Страница не найдена."), status=404)

    def do_POST(self):
        self.server.touch()
        parsed = urllib.parse.urlparse(self.path)
        supported_paths = {
            "/generate",
            "/generate-diff",
            "/api-connect",
            "/api-refresh",
            "/api-disconnect",
            "/api-project",
            "/generate-api-current",
            "/generate-api-diff",
        }
        if parsed.path not in supported_paths:
            self._send_html(self._render_home(error_message="Неподдерживаемый POST-запрос."), status=404)
            return

        try:
            fields, files = parse_multipart_form_data(self)

            if parsed.path == "/api-connect":
                settings = build_api_settings_from_fields(fields)
                self.server.api_state = api_state_from_settings(settings)
                self._send_html(self._render_home(success_message="Подключение к Scanner-VS успешно установлено."))
                return

            if parsed.path == "/api-refresh":
                settings = ensure_api_settings(self.server.api_state)
                self.server.api_state = api_state_from_settings(settings)
                self._send_html(self._render_home(success_message="Список проектов и задач обновлён."))
                return

            if parsed.path == "/api-disconnect":
                self.server.api_state = make_empty_api_state()
                self._send_html(self._render_home(success_message="API-сессия очищена."))
                return

            if parsed.path == "/api-project":
                settings = ensure_api_settings(self.server.api_state)
                project_id = _form_int(fields, "project_id", 0)
                if not project_id:
                    raise ValueError("Нужно выбрать проект Scanner-VS.")
                client = create_api_client(settings)
                client.set_current_project(project_id)
                self.server.api_state = api_state_from_settings(settings)
                self._send_html(self._render_home(success_message="Текущий проект переключён."))
                return

            if parsed.path == "/generate-api-current":
                html_body, stats = generate_full_report_from_api_state(self.server.api_state)
                report_prefix = "report_api_current"
                metadata = {
                    "title": "API current report готов",
                    "stats_cards": [
                        {"value": stats.get("assets", 0), "label": "активов"},
                        {"value": stats.get("vulns", 0), "label": "уязвимостей"},
                        {"value": stats.get("passwords", 0), "label": "паролей"},
                        {"value": stats.get("audit", 0), "label": "проверок аудита"},
                    ],
                }
                report_path = write_html_report(html_body, prefix=report_prefix)
                report_name = os.path.basename(report_path)
                self.server.generated_reports_meta[report_name] = metadata
                self._redirect(f"/viewer/{urllib.parse.quote(report_name)}")
                return

            if parsed.path == "/generate-api-diff":
                task_id = _form_int(fields, "task_id", 0)
                before_launch_id = _form_int(fields, "before_launch_id", 0)
                after_launch_id = _form_int(fields, "after_launch_id", 0)
                if not task_id or not before_launch_id or not after_launch_id:
                    raise ValueError("Для API diff нужны задача и два запуска.")
                html_body, stats = generate_diff_report_from_api_state(
                    self.server.api_state,
                    task_id,
                    before_launch_id,
                    after_launch_id,
                )
                report_prefix = "report_api_diff"
                metadata = {
                    "title": "API diff report готов",
                    "stats_cards": [
                        {"value": stats.get("before_assets", 0), "label": "активов до"},
                        {"value": stats.get("after_assets", 0), "label": "активов после"},
                        {"value": stats.get("before_vulns", 0), "label": "уязвимостей до"},
                        {"value": stats.get("after_vulns", 0), "label": "уязвимостей после"},
                        {"value": stats.get("audit_before", 0), "label": "проверок аудита до"},
                        {"value": stats.get("audit_after", 0), "label": "проверок аудита после"},
                    ],
                }
                report_path = write_html_report(html_body, prefix=report_prefix)
                report_name = os.path.basename(report_path)
                self.server.generated_reports_meta[report_name] = metadata
                self._redirect(f"/viewer/{urllib.parse.quote(report_name)}")
                return

            with tempfile.TemporaryDirectory(prefix="scanner_report_web_") as temp_dir:
                if parsed.path == "/generate":
                    saved_paths = save_uploaded_files(temp_dir, files, "inputs")
                    if not saved_paths:
                        raise ValueError("Нужно выбрать хотя бы один CSV или ZIP файл.")

                    report_prefix = sanitize_report_stem(
                        (fields.get("report_name") or ["report"])[0],
                        default="report",
                    )
                    html_body, stats = generate_full_report_from_paths(saved_paths)
                    metadata = {
                        "title": "Обычный HTML-отчет готов",
                        "stats_cards": [
                            {"value": stats.get("assets", 0), "label": "активов"},
                            {"value": stats.get("vulns", 0), "label": "уязвимостей"},
                            {"value": stats.get("passwords", 0), "label": "паролей"},
                            {"value": stats.get("audit", 0), "label": "проверок аудита"},
                        ],
                    }
                else:
                    before_paths = save_uploaded_files(temp_dir, files, "before_inputs")
                    after_paths = save_uploaded_files(temp_dir, files, "after_inputs")
                    audit_before_paths = save_uploaded_files(temp_dir, files, "audit_before_inputs")
                    audit_after_paths = save_uploaded_files(temp_dir, files, "audit_after_inputs")

                    if not before_paths:
                        raise ValueError("Для diff-отчета нужно загрузить файл(ы) уязвимостей 'до'.")
                    if not after_paths:
                        raise ValueError("Для diff-отчета нужно загрузить файл(ы) уязвимостей 'после'.")

                    report_prefix = sanitize_report_stem(
                        (fields.get("report_name") or ["report_vuln_diff"])[0],
                        default="report_vuln_diff",
                    )
                    html_body, stats = generate_diff_report_from_paths(
                        before_paths,
                        after_paths,
                        audit_before_paths=audit_before_paths,
                        audit_after_paths=audit_after_paths,
                    )
                    metadata = {
                        "title": "Diff-отчет готов",
                        "stats_cards": [
                            {"value": stats.get("before_assets", 0), "label": "активов до"},
                            {"value": stats.get("after_assets", 0), "label": "активов после"},
                            {"value": stats.get("before_vulns", 0), "label": "уязвимостей до"},
                            {"value": stats.get("after_vulns", 0), "label": "уязвимостей после"},
                            {"value": stats.get("audit_before", 0), "label": "проверок аудита до"},
                            {"value": stats.get("audit_after", 0), "label": "проверок аудита после"},
                        ],
                    }

                report_path = write_html_report(html_body, prefix=report_prefix)
                report_name = os.path.basename(report_path)
                self.server.generated_reports_meta[report_name] = metadata

            self._redirect(f"/viewer/{urllib.parse.quote(report_name)}")
        except (ValueError, ScannerApiError, ScannerApiAuthError, ScannerApiConnectionError) as exc:
            self._send_html(self._render_home(error_message=str(exc)), status=400)
        except Exception as exc:
            self._send_html(self._render_home(error_message=f"Непредвиденная ошибка: {exc}"), status=500)


def run_web_server(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True, idle_timeout: int = 1800) -> int:
    actual_port = pick_available_port(host, port)
    server = ScannerReportWebServer((host, actual_port), ScannerReportWebHandler, idle_timeout=idle_timeout)
    url = f"http://{host}:{actual_port}/"

    def _idle_watchdog():
        while True:
            time.sleep(5)
            if time.time() - server.last_activity > server.idle_timeout:
                print(f"Веб-сервер остановлен из-за бездействия более {server.idle_timeout} сек.")
                server.shutdown()
                return

    threading.Thread(target=_idle_watchdog, daemon=True).start()

    if open_browser:
        open_browser_async(url)

    print(f"Локальный веб-интерфейс доступен по адресу: {url}")
    print(f"Готовые HTML-отчеты сохраняются в: {reports_output_dir()}")
    print("Для остановки сервера откройте в браузере кнопку 'Завершить программу' или закройте процесс.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановка веб-сервера по Ctrl+C")
    finally:
        server.server_close()

    return 0


def percent(part: int, total: int) -> float:
    if total == 0:
        return 0.0
    return round(part * 100.0 / total, 1)


def asset_html_id(asset_id: str) -> str:
    """Преобразовать идентификатор актива в безопасный id для якоря в HTML."""
    return "asset-" + "".join(ch if ch.isalnum() else "-" for ch in asset_id)


def build_html_report(
    vuln_summary,
    pass_summary,
    audit_summary,
    title: str = "Отчёт по результатам сканирования",
) -> str:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def esc(s: str) -> str:
        return html.escape(str(s))

    # Подготовка данных для JS
    vulns_for_js = []
    for asset_id, rows in vuln_summary["by_asset"].items():
        asset_info = vuln_summary["asset_info"].get(asset_id, {})
        for r in rows:
            name = r.get("Name") or ""
            if not name:
                continue
            sev = (r.get("Severity") or "").lower()
            vtype = r.get("Type") or ""
            exploit = r.get("IsExploitExist")
            cvss2 = r.get("CVSSv2Score")
            cvss3 = r.get("CVSSv3Score")
            detected_at = r.get("DetectedAt") or ""
            packages = r.get("RelatedPackages") or ""
            kev = r.get("IsKev")
            source_file = r.get("_source_file", "")
            vulns_for_js.append(
                {
                    "asset_id": asset_id,
                    "asset_info": asset_info,
                    "cve": name,
                    "severity": sev,
                    "type": vtype,
                    "exploit": exploit,
                    "cvss2": cvss2,
                    "cvss3": cvss3,
                    "detected_at": detected_at,
                    "packages": packages,
                    "kev": kev,
                    "source_file": source_file,
                }
            )

    pass_for_js = []
    for asset_id, rows in pass_summary["by_asset"].items():
        asset_info = pass_summary["asset_info"].get(asset_id, {})
        for r in rows:
            service = r.get("Сервис") or r.get("Service") or ""
            port = r.get("Порт") or r.get("Port") or ""
            login = r.get("Логин") or r.get("Login") or ""
            password = r.get("Пароль") or r.get("Password") or ""
            source_file = r.get("_source_file", "")
            pass_for_js.append(
                {
                    "asset_id": asset_id,
                    "asset_info": asset_info,
                    "service": service,
                    "port": port,
                    "login": login,
                    "password": password,
                    "source_file": source_file,
                }
            )

    audit_for_js = build_audit_js_rows(
        [item for rows in audit_summary["by_asset"].values() for item in rows]
    )

    vulns_json = json.dumps(vulns_for_js, ensure_ascii=False)
    pass_json = json.dumps(pass_for_js, ensure_ascii=False)
    audit_json = json.dumps(audit_for_js, ensure_ascii=False)

    parts: List[str] = []

    parts.append(
        f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>{esc(title)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0b1020; color:#e5e9f0; margin:0; padding:0; }}
    .container {{ max-width: 1200px; margin: 0 auto; padding: 24px 24px 40px; }}
    h1, h2, h3 {{ color:#eceff4; }}
    .card {{ background:#151a30; border-radius:12px; padding:16px 20px; margin-bottom:18px; box-shadow:0 8px 24px rgba(0,0,0,0.35); }}
    .grid {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(260px,1fr)); gap:16px; }}
    .pill {{ display:inline-block; padding:2px 10px; border-radius:999px; font-size:12px; }}
    .pill-high {{ background:#3b0f15; color:#fca5a5; }}
    .pill-medium {{ background:#3b2f15; color:#fde68a; }}
    .pill-low {{ background:#102f1b; color:#a7f3d0; }}
    .metric-label {{ font-size:12px; color:#9ca3af; text-transform:uppercase; letter-spacing:0.06em; }}
    .metric-value {{ font-size:22px; font-weight:600; margin-top:2px; }}
    table {{ width:100%; border-collapse:collapse; margin-top:8px; font-size:13px; }}
    th, td {{ padding:6px 8px; border-bottom:1px solid #1f2937; text-align:left; }}
    th {{ background:#111827; position:sticky; top:0; z-index:1; }}
    tr:nth-child(even) td {{ background:#111827; }}
    .muted {{ color:#9ca3af; font-size:12px; }}
    .tag {{ display:inline-block; padding:2px 8px; border-radius:999px; background:#111827; font-size:11px; margin-right:4px; }}
    .section-title {{ margin-bottom:8px; }}
    .small {{ font-size:12px; }}
    .asset-link {{ color:#93c5fd; text-decoration:none; }}
    .asset-link:hover {{ text-decoration:underline; }}
    .chip {{ display:inline-block; padding:2px 8px; border-radius:999px; background:#1f2937; font-size:11px; margin-right:6px; }}
    .no-print {{}}
    .summary-section {{}}
    .detail-section {{}}
    .audit-rule {{ margin:4px 0; }}
    td.audit-passed, span.audit-passed {{ color:#bbf7d0; background:rgba(22,163,74,0.22); font-weight:700; }}
    td.audit-failed, span.audit-failed {{ color:#fecaca; background:rgba(185,28,28,0.22); font-weight:700; }}
    td.audit-neutral, span.audit-neutral {{ color:#d1d5db; background:rgba(107,114,128,0.22); font-weight:700; }}
    .password-cell {{ display:flex; align-items:center; gap:8px; }}
    .hidden-password {{ filter:blur(4px); user-select:none; }}
    .show-password-btn {{ padding:2px 6px; font-size:11px; border-radius:4px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer; }}
    .asset-display {{ font-weight:600; }}
    .asset-details {{ font-size:11px; color:#9ca3af; margin-top:2px; }}
    .packages-cell {{ max-width: 300px; word-wrap: break-word; }}
    td.audit-passed, span.audit-passed {{ color:#bbf7d0; background:rgba(22,163,74,0.22); font-weight:700; }}
    td.audit-failed, span.audit-failed {{ color:#fecaca; background:rgba(185,28,28,0.22); font-weight:700; }}
    td.audit-neutral, span.audit-neutral {{ color:#d1d5db; background:rgba(107,114,128,0.22); font-weight:700; }}
    .audit-row-passed td {{ background:rgba(22,163,74,0.18) !important; }}
    .audit-row-failed td {{ background:rgba(185,28,28,0.18) !important; }}
    .audit-row-neutral td {{ background:rgba(107,114,128,0.18) !important; }}
    .audit-row-matched td:first-child {{ box-shadow: inset 3px 0 0 #f59e0b; }}
    #allVulnsSection {{ display:none; }}
    body.show-all-vulns-open #allVulnsSection {{ display:block; }}
    
    /* Новые стили для печати */
    td.audit-passed, span.audit-passed {{ color:#bbf7d0 !important; background:rgba(22,163,74,0.28) !important; font-weight:700; }}
    td.audit-failed, span.audit-failed {{ color:#fecaca !important; background:rgba(185,28,28,0.28) !important; font-weight:700; }}
    td.audit-neutral, span.audit-neutral {{ color:#d1d5db !important; background:rgba(107,114,128,0.28) !important; font-weight:700; }}
    .audit-row-passed td {{ background:rgba(22,163,74,0.16) !important; }}
    .audit-row-failed td {{ background:rgba(185,28,28,0.16) !important; }}
    .audit-row-neutral td {{ background:rgba(107,114,128,0.16) !important; }}
    .audit-row-matched td:first-child {{ box-shadow: inset 3px 0 0 #f59e0b; }}
    @media print {{
      body {{ background:#ffffff; color:#000000; font-size:10pt; }}
      .no-print {{ display:none !important; }}
      .card {{ box-shadow:none; border-radius:0; background:#ffffff; color:#000000; page-break-inside:avoid; }}
      .container {{ padding:10px; max-width:100%; }}
      table {{ font-size:9pt; page-break-inside:avoid; }}
      th, td {{ padding:3px 4px; }}
      h1, h2, h3 {{ color:#000000; }}
      .packages-cell {{ max-width: 200px; word-wrap: break-word; }}
      
      /* Скрываем ненужные колонки при печати отчёта по активу */
      .print-hide {{ display:none !important; }}
      
      /* В кратком режиме скрываем детальные таблицы */
      body.print-summary .detail-section,
      body.print-summary .audit-details-table,
      body.print-summary .password-details-table,
      body.print-summary .vuln-details-table {{ display:none !important; }}
      
      /* В полном режиме показываем всё */
      body.print-full .summary-section,
      body.print-full .detail-section {{ display:block !important; }}
      body #allVulnsSection {{ display:none !important; }}
      body.show-all-vulns-open #allVulnsSection {{ display:block !important; }}
      body.print-summary #allVulnsSection {{ display:none !important; }}
      
      /* В режиме только CVE скрываем всё кроме результатов CVE */
      body.print-cve-only .card:not(#cveResults > .card) {{ display:none !important; }}
      
      /* В режиме только актив скрываем всё кроме результатов актива */
      body.print-asset-only .card:not(#assetResults > .card) {{ display:none !important; }}
      
      /* В режиме только ПО скрываем всё кроме результатов ПО */
      body.print-software-only .card:not(#softwareResults > .card) {{ display:none !important; }}
      
      /* В режиме только правил аудита скрываем всё кроме результатов аудита */
      body.print-audit-rule-only .card:not(#auditRuleResults > .card) {{ display:none !important; }}
      
      /* При печати скрываем кнопки показа паролей */
      .show-password-btn {{ display:none !important; }}
      
      /* При печати со скрытыми паролями */
      body.print-passwords-hidden .hidden-password {{ filter:blur(4px) !important; }}
      body.print-passwords-visible .hidden-password {{ filter:none !important; }}
      
      /* По умолчанию показываем пароли при печати */
      .hidden-password {{ filter:none !important; }}
      
      .asset-details {{ color:#666666; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <h1>{esc(title)}</h1>
    <p class="muted">Сформировано: {esc(now)}</p>
    <div class="no-print" style="margin:8px 0 16px; display:flex; gap:8px; flex-wrap:wrap;">
      <button onclick="printSummary()" style="padding:6px 12px; border-radius:6px; border:none; background:#059669; color:white; cursor:pointer;">
        Печать (краткий)
      </button>
      <button onclick="printFull()" style="padding:6px 12px; border-radius:6px; border:none; background:#2563eb; color:white; cursor:pointer;">
        Печать (полный)
      </button>
      <button onclick="printWithHiddenPasswords()" style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">
        Печать (скрыть пароли)
      </button>
      <button onclick="printWithVisiblePasswords()" style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">
        Печать (показать пароли)
      </button>
    </div>
"""
    )

    # Блок сводки
    total_vulns = vuln_summary["total"]
    total_vuln_assets = vuln_summary["assets"]
    total_accounts = pass_summary["total_accounts"]
    total_pass_assets = pass_summary["assets"]
    total_audit_checks = audit_summary["total_checks"]
    total_audit_assets = audit_summary["assets"]

    # Объединённый перечень активов
    all_assets = sorted(
        set(vuln_summary["by_asset"].keys())
        | set(pass_summary["by_asset"].keys())
        | set(audit_summary["by_asset"].keys())
    )

    parts.append('<div class="card summary-section"><h2 class="section-title">Сводка по всем данным</h2>')
    parts.append('<div class="grid">')
    parts.append(
        f"""  <div>
        <div class="metric-label">Уязвимости</div>
        <div class="metric-value">{total_vulns}</div>
        <div class="muted">Активов с уязвимостями: {total_vuln_assets}</div>
      </div>"""
    )
    parts.append(
        f"""  <div>
        <div class="metric-label">Подбор паролей</div>
        <div class="metric-value">{total_accounts}</div>
        <div class="muted">Активов с найденными паролями: {pass_summary["assets_with_passwords"]}</div>
      </div>"""
    )
    parts.append(
        f"""  <div>
        <div class="metric-label">Аудит конфигурации</div>
        <div class="metric-value">{total_audit_checks}</div>
        <div class="muted">Активов с аудитом: {total_audit_assets}</div>
      </div>"""
    )
    parts.append("</div></div>")

    # Источники данных
    source_files = set()
    for r in vuln_summary["by_asset"].values():
        for item in r:
            if "_source_file" in item:
                source_files.add(item["_source_file"])
    for r in pass_summary["by_asset"].values():
        for item in r:
            if "_source_file" in item:
                source_files.add(item["_source_file"])
    for r in audit_summary["by_asset"].values():
        for item in r:
            if "_source_file" in item:
                source_files.add(item["_source_file"])
    
    if source_files:
        parts.append('<div class="card summary-section">')
        parts.append('<h2 class="section-title">Источники данных</h2>')
        parts.append('<div style="max-height: 200px; overflow-y: auto;">')
        parts.append('<ul class="small">')
        for source in sorted(source_files):
            parts.append(f'<li>{esc(source)}</li>')
        parts.append('</ul>')
        parts.append('</div>')
        parts.append('</div>')

    # Фильтр по уязвимости
    parts.append('<div class="card detail-section no-print">')
    parts.append('<h2 class="section-title">Фильтр по уязвимости (CVE)</h2>')
    parts.append('<p class="small">Введите идентификатор уязвимости и нажмите «Найти».</p>')
    parts.append(
        '<div style="margin-top:8px; display:flex; flex-wrap:wrap; gap:8px;">'
        '<input id="cveInput" type="text" placeholder="CVE-2019-14491" '
        'style="flex:1 1 240px; min-width:200px; padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;" />'
        '<button onclick="filterByCve()" '
        'style="padding:6px 12px; border-radius:6px; border:none; background:#2563eb; color:white; cursor:pointer;">Найти</button>'
        '<button onclick="clearCveFilter()" '
        'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Очистить</button>'
        '<button onclick="printCveResults()" '
        'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Печать (только результаты)</button>'
        '</div>'
    )
    parts.append("</div>")
    parts.append('<div id="cveResults"></div>')

    # Фильтр по ПО
    parts.append('<div class="card detail-section no-print">')
    parts.append('<h2 class="section-title">Поиск по ПО (название пакета)</h2>')
    parts.append('<p class="small">Введите название ПО или пакета для поиска связанных уязвимостей.</p>')
    parts.append(
        '<div style="margin-top:8px; display:flex; flex-wrap:wrap; gap:8px;">'
        '<input id="softwareInput" type="text" placeholder="openssl, apache, nginx" '
        'style="flex:1 1 240px; min-width:200px; padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;" />'
        '<button onclick="filterBySoftware()" '
        'style="padding:6px 12px; border-radius:6px; border:none; background:#7c3aed; color:white; cursor:pointer;">Найти по ПО</button>'
        '<button onclick="clearSoftwareFilter()" '
        'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Очистить</button>'
        '<button onclick="printSoftwareResults()" '
        'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Печать (только результаты)</button>'
        '</div>'
    )
    parts.append("</div>")
    parts.append('<div id="softwareResults"></div>')

    # Фильтр по активам
    parts.append('<div class="card detail-section no-print">')
    parts.append('<h2 class="section-title">Поиск по активу (IP / FQDN / хост)</h2>')
    parts.append('<p class="small">Введите IP, FQDN или часть имени хоста и нажмите «Найти».</p>')
    parts.append(
        '<div style="margin-top:8px; display:flex; flex-wrap:wrap; gap:8px;">'
        '<input id="assetInput" type="text" placeholder="10.0.9.58 или astra" '
        'style="flex:1 1 240px; min-width:200px; padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;" />'
        '<button onclick="filterByAsset()" '
        'style="padding:6px 12px; border-radius:6px; border:none; background:#16a34a; color:white; cursor:pointer;">Найти</button>'
        '<button onclick="clearAssetFilter()" '
        'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Очистить</button>'
        '<button onclick="printAssetResults()" '
        'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Печать (только актив)</button>'
        '</div>'
    )
    parts.append("</div>")
    parts.append('<div id="assetResults"></div>')

    # Фильтр по правилам аудита
    parts.append('<div class="card detail-section no-print">')
    parts.append('<h2 class="section-title">Поиск по правилу аудита</h2>')
    parts.append('<p class="small">Введите имя правила, группу или часть текста сообщения, чтобы найти активы и результаты проверки.</p>')
    parts.append(
        '<div style="margin-top:8px; display:flex; flex-wrap:wrap; gap:8px;">'
        '<input id="auditRuleInput" type="text" placeholder="ssh, sudo, passwd, порт, 22" '
        'style="flex:1 1 240px; min-width:220px; padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;" />'
        '<select id="auditRuleResultInput" style="padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;">'
        '<option value="">Любой результат</option>'
        '<option value="not_passed">Только not_passed</option>'
        '<option value="passed">Только passed</option>'
        '</select>'
        '<button onclick="filterByAuditRule()" '
        'style="padding:6px 12px; border-radius:6px; border:none; background:#d97706; color:white; cursor:pointer;">Найти правило</button>'
        '<button onclick="clearAuditRuleFilter()" '
        'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Очистить</button>'
        '<button onclick="printAuditRuleResults()" '
        'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Печать (только результаты)</button>'
        '</div>'
    )
    parts.append("</div>")
    parts.append('<div id="auditRuleResults"></div>')

    # Детали по уязвимостям
    parts.append('<div class="card summary-section">')
    parts.append('<h2 class="section-title">Уязвимости</h2>')
    if total_vulns == 0:
        parts.append('<p class="muted">Данные по уязвимостям отсутствуют.</p>')
    else:
        sev = vuln_summary["severity_counts"]
        parts.append('<div class="small">')
        for level in ("critical", "high", "medium", "low", "info"):
            if sev.get(level, 0):
                cls = "pill-medium"
                if level in ("critical", "high"):
                    cls = "pill-high"
                elif level in ("low", "info"):
                    cls = "pill-low"
                parts.append(
                    f'<span class="pill {cls}">{esc(level)}: {sev[level]}</span> '
                )
        parts.append("</div>")

        parts.append(
            '<div class="detail-section" style="display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;">'
            '<h3 style="margin:0;">Топ 20 уязвимостей (по количеству обнаружений)</h3>'
            '<button id="toggleAllVulnsBtn" onclick="toggleAllVulns()" '
            'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">'
            'Показать все уязвимости</button>'
            '</div>'
        )
        parts.append('<table class="detail-section"><thead><tr><th>Идентификатор</th><th>Критичность</th><th>Max CVSS</th><th>Количество</th></tr></thead><tbody>')
        for item in vuln_summary["top_cves"]:
            name = item["name"]
            sev_name = item["severity"] or "-"
            max_cvss = item["max_cvss"]
            count = item["count"]
            cvss_text = f"{max_cvss:.1f}" if max_cvss >= 0 else "-"
            parts.append(
                f"<tr><td>{esc(name)}</td><td>{esc(sev_name)}</td><td>{esc(cvss_text)}</td><td>{count}</td></tr>"
            )
        parts.append("</tbody></table>")
        parts.append('<div id="allVulnsSection" class="detail-section" style="display:none; margin-top:16px;">')
        parts.append("<h3>Все уязвимости</h3>")
        parts.append(
            '<div class="no-print" style="margin:8px 0 12px; display:flex; gap:8px; flex-wrap:wrap; align-items:center;">'
            '<input id="allVulnsSearch" type="text" placeholder="CVE/BDU" '
            'style="flex:1 1 220px; min-width:180px; padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;" />'
            '<select id="allVulnsSeverity" style="padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;">'
            '<option value="">Все критичности</option>'
            '<option value="critical">critical</option>'
            '<option value="high">high</option>'
            '<option value="medium">medium</option>'
            '<option value="low">low</option>'
            '<option value="info">info</option>'
            '</select>'
            '<input id="allVulnsMinCvss" type="number" min="0" max="10" step="0.1" placeholder="CVSS от" '
            'style="width:110px; padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;" />'
            '<select id="allVulnsSort" style="padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;">'
            '<option value="severity_cvss">Сортировка: критичность и CVSS</option>'
            '<option value="cvss">Сортировка: CVSS</option>'
            '<option value="count">Сортировка: количество</option>'
            '<option value="name">Сортировка: имя</option>'
            '</select>'
            '<button onclick="applyAllVulnsFilters()" '
            'style="padding:6px 12px; border-radius:6px; border:none; background:#2563eb; color:white; cursor:pointer;">Применить</button>'
            '<button onclick="resetAllVulnsFilters()" '
            'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Сбросить</button>'
            '</div>'
        )
        parts.append('<p id="allVulnsStats" class="muted small" style="margin:0 0 8px;"></p>')
        parts.append('<table><thead><tr><th>Идентификатор</th><th>Критичность</th><th>Max CVSS</th><th>Количество</th></tr></thead><tbody id="allVulnsTableBody">')
        for item in vuln_summary["all_cves"]:
            name = item["name"]
            sev_name = item["severity"] or ""
            sev_rank = item["severity_rank"]
            max_cvss = item["max_cvss"]
            count = item["count"]
            cvss_text = f"{max_cvss:.1f}" if max_cvss >= 0 else "-"
            parts.append(
                f'<tr data-name="{esc(name.upper())}" data-severity="{esc(sev_name)}" '
                f'data-severity-rank="{sev_rank}" data-cvss="{max_cvss if max_cvss >= 0 else -1}" data-count="{count}">'
                f"<td>{esc(name)}</td><td>{esc(sev_name or '-')}</td><td>{esc(cvss_text)}</td><td>{count}</td></tr>"
            )
        parts.append("</tbody></table>")
        parts.append("</div>")
    parts.append("</div>")

    # Подбор паролей
    parts.append('<div class="card summary-section">')
    parts.append('<h2 class="section-title">Подбор паролей</h2>')
    if total_accounts == 0:
        parts.append('<p class="muted">Данные по подбору паролей отсутствуют.</p>')
    else:
        parts.append("<h3 class=\"detail-section\">Активы с найденными паролями</h3>")
        parts.append('<table class="detail-section"><thead><tr><th>Актив</th><th>Найдено паролей</th></tr></thead><tbody>')
        for asset_id, count in sorted(
            pass_summary["with_password"].items(), key=lambda x: x[1], reverse=True
        ):
            asset_info = pass_summary["asset_info"].get(asset_id, {})
            display_name = asset_info.get('display_name', asset_id)
            parts.append(
                f"<tr><td>{esc(display_name)}</td><td>{count}</td></tr>"
            )
        parts.append("</tbody></table>")
    parts.append("</div>")

    # Аудит конфигурации
    parts.append('<div class="card summary-section">')
    parts.append('<h2 class="section-title">Аудит конфигурации</h2>')
    if total_audit_checks == 0:
        parts.append('<p class="muted">Данные аудита отсутствуют.</p>')
    else:
        parts.append("<h3 class=\"detail-section\">Сводка по активам</h3>")
        parts.append(
            '<table class="detail-section"><thead><tr><th>Актив</th><th>Проверок всего</th><th>Пройдено</th><th>Не пройдено</th><th>Соответствие</th></tr></thead><tbody>'
        )
        for asset_id, stats in sorted(
            audit_summary["per_asset"].items(),
            key=lambda x: percent(x[1]["passed"], x[1]["total"]),
        ):
            p = stats["passed"]
            f_ = stats["failed"]
            t = stats["total"]
            asset_info = audit_summary["asset_info"].get(asset_id, {})
            display_name = asset_info.get('display_name', asset_id)
            parts.append(
                f"<tr><td><a class=\"asset-link\" href=\"#{asset_html_id(asset_id)}\">{esc(display_name)}</a></td><td>{t}</td><td>{p}</td><td>{f_}</td><td>{percent(p, t)}%</td></tr>"
            )
        parts.append("</tbody></table>")
    parts.append("</div>")

    # Карточки активов с детализацией аудита
    if all_assets:
        parts.append('<div class="card summary-section">')
        parts.append('<h2 class="section-title">Карточки активов</h2>')
        parts.append('<p class="muted small">Нажмите на название актива в таблице выше, чтобы перейти к соответствующей карточке.</p>')
        
        for asset_id in all_assets:
            aid = asset_html_id(asset_id)
            vuln_list = vuln_summary["by_asset"].get(asset_id, [])
            pass_list = pass_summary["by_asset"].get(asset_id, [])
            audit_list = audit_summary["by_asset"].get(asset_id, [])
            audit_stats = audit_summary["per_asset"].get(asset_id)
            
            # Получаем информацию об активе из разных источников
            asset_info = None
            for source in [vuln_summary, pass_summary, audit_summary]:
                if asset_id in source.get("asset_info", {}):
                    asset_info = source["asset_info"][asset_id]
                    break
            
            if not asset_info:
                asset_info = {"display_name": asset_id}
            
            display_name = asset_info.get('display_name', asset_id)

            # Уязвимости по активу
            sev_counter = Counter()
            for r in vuln_list:
                sev = (r.get("Severity") or "").lower()
                if sev:
                    sev_counter[sev] += 1

            # Пароли по активу
            compromised = 0
            for r in pass_list:
                pwd = r.get("Пароль") or r.get("Password") or ""
                if pwd.strip():
                    compromised += 1

            parts.append(f'<div id="{esc(aid)}" style="margin-top:24px; padding-top:16px; border-top:1px solid #1f2937;">')
            
            # Заголовок с детальной информацией об активе
            parts.append(f'<div class="asset-display">{esc(display_name)}</div>')
            
            # Детали актива (IP, если не включен в display_name)
            ip = asset_info.get('ip', '')
            if ip and ip not in display_name:
                parts.append(f'<div class="asset-details">IP: {ip}</div>')
            
            parts.append('<div class="grid">')

            # Блок уязвимостей
            parts.append("<div>")
            parts.append('<div class="metric-label">Уязвимости</div>')
            parts.append(f'<div class="metric-value">{len(vuln_list)}</div>')
            if sev_counter:
                parts.append('<div class="small">')
                for level, count in sev_counter.most_common():
                    cls = "pill-medium"
                    if level in ("critical", "high"):
                        cls = "pill-high"
                    elif level in ("low", "info"):
                        cls = "pill-low"
                    parts.append(
                        f'<span class="pill {cls}">{esc(level)}: {count}</span> '
                    )
                parts.append("</div>")
            else:
                parts.append('<p class="muted small">Данных по уязвимостям нет.</p>')
            parts.append("</div>")

            # Блок паролей
            parts.append("<div>")
            parts.append('<div class="metric-label">Подбор паролей</div>')
            parts.append(f'<div class="metric-value">{len(pass_list)}</div>')
            if compromised:
                parts.append(f'<p class="small">Учётных записей с найденным паролем: {compromised}</p>')
            else:
                parts.append('<p class="muted small">Подобранных паролей не обнаружено.</p>')
            parts.append("</div>")

            # Блок аудита
            parts.append("<div>")
            parts.append('<div class="metric-label">Аудит конфигурации</div>')
            if audit_stats:
                p = audit_stats["passed"]
                f_ = audit_stats["failed"]
                t = audit_stats["total"]
                parts.append(f'<div class="metric-value">{t}</div>')
                parts.append(
                    f'<p class="small">Пройдено: {p} • Не пройдено: {f_} • Соответствие: {percent(p, t)}%</p>'
                )
            else:
                parts.append('<p class="muted small">Данные аудита отсутствуют.</p>')
            parts.append("</div>")

            parts.append("</div>")  # .grid
            
            # Детали аудита (скрыты в кратком режиме)
            if audit_list:
                parts.append('<div class="audit-details-table detail-section" style="margin-top:16px;">')
                parts.append('<h4>Детали аудита</h4>')
                parts.append('<table style="font-size:11px;">')
                parts.append('<thead><tr><th>Правило</th><th>Результат</th><th>Группа</th><th>Сообщения</th></tr></thead><tbody>')
                
                # Сортируем: сначала не пройденные, затем пройденные
                audit_sorted = sorted(audit_list, key=lambda x: (x.get("Result") or "").lower() != "passed")
                
                for r in audit_sorted:
                    name = r.get("Name") or ""
                    result = (r.get("Result") or "").lower()
                    group = r.get("Group") or ""
                    failures = r.get("FailureMessages") or ""
                    
                    result_class = audit_result_class(result)
                    result_text = audit_result_label(result)
                    
                    # Ограничиваем длину названия правила
                    if len(name) > 80:
                        name = name[:77] + "..."
                    
                    parts.append(
                        f'<tr><td>{esc(name)}</td>'
                        f'<td class="{result_class}">{esc(result_text)}</td>'
                        f'<td>{esc(group)}</td>'
                        f'<td>{esc(failures[:100])}{"..." if len(failures) > 100 else ""}</td></tr>'
                    )
                parts.append("</tbody></table>")
                parts.append("</div>")
            
            # Детали паролей (скрыты в кратком режиме)
            if pass_list:
                parts.append('<div class="password-details-table detail-section" style="margin-top:16px;">')
                parts.append('<h4>Найденные учётные данные</h4>')
                parts.append('<table style="font-size:11px;">')
                parts.append('<thead><tr><th>Сервис</th><th>Порт</th><th>Логин</th><th>Пароль</th><th class="no-print">Действия</th></tr></thead><tbody>')
                
                for idx, r in enumerate(pass_list):
                    service = r.get("Сервис") or r.get("Service") or ""
                    port = r.get("Порт") or r.get("Port") or ""
                    login = r.get("Логин") or r.get("Login") or ""
                    password = r.get("Пароль") or r.get("Password") or ""
                    
                    parts.append(
                        f'<tr>'
                        f'<td>{esc(service)}</td>'
                        f'<td>{esc(port)}</td>'
                        f'<td>{esc(login)}</td>'
                        f'<td class="password-cell">'
                        f'<span id="password-{aid}-{idx}" class="hidden-password">{esc(password) if password else ""}</span>'
                        f'</td>'
                        f'<td class="no-print">'
                        f'<button onclick="togglePassword(\'password-{aid}-{idx}\', this)" class="show-password-btn">Показать</button>'
                        f'</td>'
                        f'</tr>'
                    )
                parts.append("</tbody></table>")
                parts.append("</div>")
            
            parts.append("</div>")  # карточка актива
        parts.append("</div>")  # card с карточками

    # Встраиваем JS-данные и логику
    parts.append(
        f"""
    <script>
      (function() {{
        var vulnData = {vulns_json};
        var passData = {pass_json};
        var auditData = {audit_json};

        function setPrintMode(mode) {{
          document.body.classList.remove('print-summary', 'print-full', 'print-cve-only', 'print-asset-only', 'print-software-only', 'print-audit-rule-only', 'print-passwords-hidden', 'print-passwords-visible');
          if (mode) {{
            document.body.classList.add(mode);
          }}
        }}

        function syncAllVulnsPrintState() {{
          var section = document.getElementById("allVulnsSection");
          if (!section) return;

          var isOpen = section.style.display === "block";
          document.body.classList.toggle('show-all-vulns-open', isOpen);
        }}

        window.onbeforeprint = function() {{
          syncAllVulnsPrintState();
        }};

        window.onafterprint = function() {{
          syncAllVulnsPrintState();
          setPrintMode(null);
        }};

        window.printSummary = function() {{
          setPrintMode('print-summary');
          window.print();
        }};

        window.printFull = function() {{
          setPrintMode('print-full');
          window.print();
        }};

        window.printWithHiddenPasswords = function() {{
          setPrintMode('print-passwords-hidden');
          window.print();
        }};

        window.printWithVisiblePasswords = function() {{
          setPrintMode('print-passwords-visible');
          window.print();
        }};

        function normalizeCve(s) {{
          return (s || "").trim().toUpperCase();
        }}

        function getAssetDisplayName(assetInfo) {{
          if (!assetInfo) return "UNKNOWN_ASSET";
          return assetInfo.display_name || assetInfo.asset_id || "UNKNOWN_ASSET";
        }}

        function escapeHtml(str) {{
          if (str === null || str === undefined) return "";
          return String(str)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
        }}

        function getAuditResultMeta(result) {{
          var value = String(result || '').toLowerCase();
          if (value === 'passed') {{
            return {{ label: 'Пройдено', cls: 'audit-passed' }};
          }}
          if (value === 'not_passed') {{
            return {{ label: 'Не пройдено', cls: 'audit-failed' }};
          }}
          if (value === 'not_reproducible' || value === 'non_reproducible' || value === 'not_reproduced' || value === 'невоспроизводимо' || value === 'не воспроизводимо') {{
            return {{ label: 'Не воспроизводимо', cls: 'audit-neutral' }};
          }}
          return {{ label: result || '-', cls: 'audit-neutral' }};
        }}

        function getSeverityRank(severity) {{
          var ranks = {{
            critical: 5,
            high: 4,
            medium: 3,
            low: 2,
            info: 1
          }};
          return ranks[(severity || "").toLowerCase()] || 0;
        }}

        function getNumericValue(elementId) {{
          var element = document.getElementById(elementId);
          if (!element) return null;
          var raw = String(element.value || "").trim().replace(",", ".");
          if (!raw) return null;
          var parsed = parseFloat(raw);
          return isNaN(parsed) ? null : parsed;
        }}

        function updateAllVulnsStats(visibleCount, totalCount) {{
          var stats = document.getElementById("allVulnsStats");
          if (!stats) return;
          stats.textContent = "Показано уязвимостей: " + visibleCount + " из " + totalCount;
        }}

        window.applyAllVulnsFilters = function() {{
          var tbody = document.getElementById("allVulnsTableBody");
          if (!tbody) return;

          var rows = Array.prototype.slice.call(tbody.querySelectorAll("tr"));
          var searchInput = document.getElementById("allVulnsSearch");
          var severityInput = document.getElementById("allVulnsSeverity");
          var sortInput = document.getElementById("allVulnsSort");

          var search = ((searchInput && searchInput.value) || "").trim().toUpperCase();
          var severity = ((severityInput && severityInput.value) || "").trim().toLowerCase();
          var minCvss = getNumericValue("allVulnsMinCvss");
          var sortBy = ((sortInput && sortInput.value) || "severity_cvss").trim();
          var visibleRows = [];

          rows.forEach(function(row) {{
            var rowName = (row.getAttribute("data-name") || "").toUpperCase();
            var rowSeverity = (row.getAttribute("data-severity") || "").toLowerCase();
            var rowCvss = parseFloat(row.getAttribute("data-cvss") || "-1");

            var matchesSearch = !search || rowName.indexOf(search) !== -1;
            var matchesSeverity = !severity || rowSeverity === severity;
            var matchesCvss = minCvss === null || rowCvss >= minCvss;
            var isVisible = matchesSearch && matchesSeverity && matchesCvss;

            row.style.display = isVisible ? "" : "none";
            if (isVisible) {{
              visibleRows.push(row);
            }}
          }});

          visibleRows.sort(function(a, b) {{
            var aName = (a.getAttribute("data-name") || "").toLowerCase();
            var bName = (b.getAttribute("data-name") || "").toLowerCase();
            var aSeverity = parseInt(a.getAttribute("data-severity-rank") || "0", 10);
            var bSeverity = parseInt(b.getAttribute("data-severity-rank") || "0", 10);
            var aCvss = parseFloat(a.getAttribute("data-cvss") || "-1");
            var bCvss = parseFloat(b.getAttribute("data-cvss") || "-1");
            var aCount = parseInt(a.getAttribute("data-count") || "0", 10);
            var bCount = parseInt(b.getAttribute("data-count") || "0", 10);

            if (sortBy === "cvss") {{
              if (bCvss !== aCvss) return bCvss - aCvss;
              if (bSeverity !== aSeverity) return bSeverity - aSeverity;
              if (bCount !== aCount) return bCount - aCount;
              return aName.localeCompare(bName);
            }}

            if (sortBy === "count") {{
              if (bCount !== aCount) return bCount - aCount;
              if (bSeverity !== aSeverity) return bSeverity - aSeverity;
              if (bCvss !== aCvss) return bCvss - aCvss;
              return aName.localeCompare(bName);
            }}

            if (sortBy === "name") {{
              return aName.localeCompare(bName);
            }}

            if (bSeverity !== aSeverity) return bSeverity - aSeverity;
            if (bCvss !== aCvss) return bCvss - aCvss;
            if (bCount !== aCount) return bCount - aCount;
            return aName.localeCompare(bName);
          }});

          visibleRows.forEach(function(row) {{
            tbody.appendChild(row);
          }});

          updateAllVulnsStats(visibleRows.length, rows.length);
        }};

        window.resetAllVulnsFilters = function() {{
          var searchInput = document.getElementById("allVulnsSearch");
          var severityInput = document.getElementById("allVulnsSeverity");
          var cvssInput = document.getElementById("allVulnsMinCvss");
          var sortInput = document.getElementById("allVulnsSort");

          if (searchInput) searchInput.value = "";
          if (severityInput) severityInput.value = "";
          if (cvssInput) cvssInput.value = "";
          if (sortInput) sortInput.value = "severity_cvss";

          window.applyAllVulnsFilters();
        }};

        window.printCveResults = function() {{
          setPrintMode('print-cve-only');
          window.print();
        }};

        window.printAssetResults = function() {{
          setPrintMode('print-asset-only');
          window.print();
        }};

        window.printSoftwareResults = function() {{
          setPrintMode('print-software-only');
          window.print();
        }};

        window.printAuditRuleResults = function() {{
          setPrintMode('print-audit-rule-only');
          window.print();
        }};

        window.togglePassword = function(passwordId, btn) {{
          var span = document.getElementById(passwordId);
          if (!span) return;
          
          if (span.classList.contains('hidden-password')) {{
            span.classList.remove('hidden-password');
            btn.textContent = 'Скрыть';
          }} else {{
            span.classList.add('hidden-password');
            btn.textContent = 'Показать';
          }}
        }};

        window.filterByAuditRule = function() {{
          var input = document.getElementById("auditRuleInput");
          var resultInput = document.getElementById("auditRuleResultInput");
          if (!input || !resultInput) return;

          var q = (input.value || "").trim().toLowerCase();
          var resultFilter = (resultInput.value || "").trim().toLowerCase();
          var container = document.getElementById("auditRuleResults");
          if (!container) return;
          container.innerHTML = "";
          if (!q && !resultFilter) return;

          var matchingRows = [];
          var assets = {{}};
          for (var i = 0; i < auditData.length; i++) {{
            var row = auditData[i];
            var rowResult = (row.result || "").toLowerCase();
            var hay = ((row.search_blob || '') + ' ' + (row.name || '') + ' ' + (row.group || '') + ' ' + (row.failures || '')).toLowerCase();
            if (q && hay.indexOf(q) === -1) continue;
            if (resultFilter && rowResult !== resultFilter) continue;

            matchingRows.push(row);
            var assetId = row.asset_id || "UNKNOWN_ASSET";
            if (!assets[assetId]) {{
              assets[assetId] = {{
                total: 0,
                passed: 0,
                failed: 0,
                asset_info: row.asset_info || {{}}
              }};
            }}
            assets[assetId].total += 1;
            if (rowResult === 'passed') assets[assetId].passed += 1;
            else assets[assetId].failed += 1;
          }}

          if (!matchingRows.length) {{
            container.innerHTML = '<div class="card"><p class="muted">Совпадений по правилу аудита не найдено.</p></div>';
            return;
          }}

          matchingRows.sort(function(a, b) {{
            var aRes = (a.result || '').toLowerCase();
            var bRes = (b.result || '').toLowerCase();
            if (aRes !== bRes) return aRes === 'passed' ? 1 : -1;
            var aAsset = getAssetDisplayName(a.asset_info);
            var bAsset = getAssetDisplayName(b.asset_info);
            if (aAsset !== bAsset) return aAsset.localeCompare(bAsset);
            return String(a.name || '').localeCompare(String(b.name || ''));
          }});

          var assetIds = Object.keys(assets).sort(function(a, b) {{
            return getAssetDisplayName(assets[a].asset_info).localeCompare(getAssetDisplayName(assets[b].asset_info));
          }});

          var html = '';
          html += '<div class="card">';
          html += '<h2 class="section-title">Результаты поиска по правилу аудита</h2>';
          html += '<p class="small">Найдено совпадений: ' + matchingRows.length + ', затронуто активов: ' + assetIds.length + '</p>';
          html += '<table><thead><tr><th>Актив</th><th>Совпадений</th><th>Passed</th><th>Not passed</th></tr></thead><tbody>';
          for (var ai = 0; ai < assetIds.length; ai++) {{
            var assetId = assetIds[ai];
            var info = assets[assetId];
            html += '<tr>';
            html += '<td>' + escapeHtml(getAssetDisplayName(info.asset_info)) + '</td>';
            html += '<td>' + info.total + '</td>';
            html += '<td>' + info.passed + '</td>';
            html += '<td>' + info.failed + '</td>';
            html += '</tr>';
          }}
          html += '</tbody></table>';

          html += '<h3 style="margin-top:16px;">Детальные проверки</h3>';
          html += '<table><thead><tr>'
               + '<th>Актив</th>'
               + '<th>Правило</th>'
               + '<th>Группа</th>'
               + '<th>Результат</th>'
               + '<th>Сообщения</th>'
               + '</tr></thead><tbody>';
          for (var j = 0; j < matchingRows.length; j++) {{
            var row = matchingRows[j];
            var resultMeta = getAuditResultMeta(row.result || '');
            html += '<tr>';
            html += '<td>' + escapeHtml(getAssetDisplayName(row.asset_info)) + '</td>';
            html += '<td>' + escapeHtml(row.name || '') + '</td>';
            html += '<td>' + escapeHtml(row.group || '') + '</td>';
            html += '<td class="' + resultMeta.cls + '">' + escapeHtml(resultMeta.label) + '</td>';
            html += '<td>' + escapeHtml(row.failures || '') + '</td>';
            html += '</tr>';
          }}
          html += '</tbody></table>';
          html += '<p class="small" style="margin-top:8px;">Если сканер выгружает фактическое значение правила в сообщении, его тоже можно найти через этот поиск.</p>';
          html += '</div>';
          container.innerHTML = html;
        }};

        window.clearAuditRuleFilter = function() {{
          var input = document.getElementById("auditRuleInput");
          var resultInput = document.getElementById("auditRuleResultInput");
          if (input) input.value = "";
          if (resultInput) resultInput.value = "";
          var container = document.getElementById("auditRuleResults");
          if (container) container.innerHTML = "";
        }};

        window.toggleAllVulns = function() {{
          var section = document.getElementById("allVulnsSection");
          var btn = document.getElementById("toggleAllVulnsBtn");
          if (!section || !btn) return;

          var isHidden = section.style.display === "none" || !section.style.display;
          section.style.display = isHidden ? "block" : "none";
          if (isHidden) {{
            window.applyAllVulnsFilters();
          }}
          syncAllVulnsPrintState();
          btn.textContent = isHidden ? 'Скрыть все уязвимости' : 'Показать все уязвимости';
        }};

        window.filterByCve = function() {{
          var input = document.getElementById("cveInput");
          if (!input) return;
          var query = normalizeCve(input.value);
          var container = document.getElementById("cveResults");
          if (!container) return;
          container.innerHTML = "";
          if (!query) return;

          var assets = {{}};
          var rows = [];
          for (var i = 0; i < vulnData.length; i++) {{
            var row = vulnData[i];
            var cve = normalizeCve(row.cve);
            if (cve.indexOf(query) === -1) continue;
            var assetId = row.asset_id || "UNKNOWN_ASSET";
            if (!assets[assetId]) {{
              assets[assetId] = {{ 
                count: 0, 
                sev: {{}},
                asset_info: row.asset_info || {{}}
              }};
            }}
            assets[assetId].count += 1;
            var sv = (row.severity || "").toLowerCase();
            if (!assets[assetId].sev[sv]) assets[assetId].sev[sv] = 0;
            assets[assetId].sev[sv] += 1;
            rows.push(row);
          }}

          var keys = Object.keys(assets);
          if (!keys.length) {{
            container.innerHTML = '<div class="card"><p class="muted">Уязвимость не найдена в данных.</p></div>';
            return;
          }}

          keys.sort();
          var html = '';
          html += '<div class="card">';
          html += '<h2 class="section-title">Активы с уязвимостью ' + query + '</h2>';
          html += '<table><thead><tr><th>Актив</th><th>Количество совпадений</th><th>По уровням</th></tr></thead><tbody>';
          for (var idx = 0; idx < keys.length; idx++) {{
            var assetId = keys[idx];
            var info = assets[assetId];
            var displayName = getAssetDisplayName(info.asset_info);
            html += '<tr>';
            html += '<td>' + escapeHtml(displayName) + '</td>';
            html += '<td>' + info.count + '</td>';
            var sevParts = [];
            for (var level in info.sev) {{
              if (!info.sev.hasOwnProperty(level)) continue;
              var label = level || 'unknown';
              sevParts.push(label + ': ' + info.sev[level]);
            }}
            html += '<td>' + (sevParts.length ? sevParts.join(', ') : '-') + '</td>';
            html += '</tr>';
          }}
          html += '</tbody></table>';

          // Детальные записи по уязвимости
          html += '<h3 style="margin-top:16px;">Детальная информация по уязвимости ' + query + '</h3>';
          html += '<table><thead><tr>'
               + '<th>Актив</th>'
               + '<th>CVE/BDU</th>'
               + '<th>Уровень</th>'
               + '<th>Уязвимое ПО</th>'
               + '<th>CVSS3</th>'
               + '</tr></thead><tbody>';
          for (var j = 0; j < rows.length; j++) {{
            var r = rows[j];
            var displayName = getAssetDisplayName(r.asset_info);
            var kev = String(r.kev).toLowerCase() === 'true' ? ' (KEV)' : '';
            var pkgs = r.packages || '';
            // Убираем ограничение длины для печати
            html += '<tr>';
            html += '<td>' + escapeHtml(displayName) + '</td>';
            html += '<td>' + escapeHtml(r.cve) + kev + '</td>';
            html += '<td>' + escapeHtml(r.severity || '') + '</td>';
            html += '<td class="packages-cell">' + escapeHtml(pkgs) + '</td>';
            html += '<td>' + escapeHtml(r.cvss3 || '') + '</td>';
            html += '</tr>';
          }}
          html += '</tbody></table>';
          html += '<p class="small" style="margin-top:8px;">Для печати только этого блока используйте кнопку «Печать (только результаты)» выше.</p>';
          html += '</div>';
          container.innerHTML = html;
        }};

        window.clearCveFilter = function() {{
          var input = document.getElementById("cveInput");
          if (input) input.value = "";
          var container = document.getElementById("cveResults");
          if (container) container.innerHTML = "";
        }};

        window.filterBySoftware = function() {{
          var input = document.getElementById("softwareInput");
          if (!input) return;
          var q = (input.value || "").trim().toLowerCase();
          var container = document.getElementById("softwareResults");
          if (!container) return;
          container.innerHTML = "";
          if (!q) return;

          var assets = {{}};
          var rows = [];
          for (var i = 0; i < vulnData.length; i++) {{
            var row = vulnData[i];
            var packages = (row.packages || "").toLowerCase();
            if (packages.indexOf(q) === -1) continue;
            var assetId = row.asset_id || "UNKNOWN_ASSET";
            if (!assets[assetId]) {{
              assets[assetId] = {{ 
                count: 0, 
                sev: {{}}, 
                packages: new Set(),
                asset_info: row.asset_info || {{}}
              }};
            }}
            assets[assetId].count += 1;
            var sv = (row.severity || "").toLowerCase();
            if (!assets[assetId].sev[sv]) assets[assetId].sev[sv] = 0;
            assets[assetId].sev[sv] += 1;
            // Добавляем уникальные пакеты для актива
            if (row.packages) {{
              var pkgList = row.packages.split(/[,;]/).map(function(p) {{ return p.trim(); }});
              pkgList.forEach(function(pkg) {{
                if (pkg.toLowerCase().indexOf(q) !== -1) {{
                  assets[assetId].packages.add(pkg);
                }}
              }});
            }}
            rows.push(row);
          }}

          var keys = Object.keys(assets);
          if (!keys.length) {{
            container.innerHTML = '<div class="card"><p class="muted">ПО не найдено в данных уязвимостей.</p></div>';
            return;
          }}

          keys.sort();
          var html = '';
          html += '<div class="card">';
          html += '<h2 class="section-title">Результаты поиска по ПО: "' + escapeHtml(q) + '"</h2>';
          html += '<table><thead><tr><th>Актив</th><th>Количество уязвимостей</th><th>По уровням</th><th>Найденные пакеты</th></tr></thead><tbody>';
          for (var idx = 0; idx < keys.length; idx++) {{
            var assetId = keys[idx];
            var info = assets[assetId];
            var displayName = getAssetDisplayName(info.asset_info);
            html += '<tr>';
            html += '<td>' + escapeHtml(displayName) + '</td>';
            html += '<td>' + info.count + '</td>';
            var sevParts = [];
            for (var level in info.sev) {{
              if (!info.sev.hasOwnProperty(level)) continue;
              var label = level || 'unknown';
              sevParts.push(label + ': ' + info.sev[level]);
            }}
            html += '<td>' + (sevParts.length ? sevParts.join(', ') : '-') + '</td>';
            var packagesArray = Array.from(info.packages);
            html += '<td>' + (packagesArray.length ? packagesArray.slice(0, 3).join(', ') + (packagesArray.length > 3 ? '...' : '') : '-') + '</td>';
            html += '</tr>';
          }}
          html += '</tbody></table>';

          // Детальные записи по ПО
          html += '<h3 style="margin-top:16px;">Детальная информация по уязвимостям с ПО "' + escapeHtml(q) + '"</h3>';
          html += '<table><thead><tr>'
               + '<th>Актив</th>'
               + '<th>CVE/BDU</th>'
               + '<th>Уровень</th>'
               + '<th>Уязвимое ПО</th>'
               + '<th>CVSS3</th>'
               + '</tr></thead><tbody>';
          for (var j = 0; j < rows.length; j++) {{
            var r = rows[j];
            var displayName = getAssetDisplayName(r.asset_info);
            var kev = String(r.kev).toLowerCase() === 'true' ? ' (KEV)' : '';
            var pkgs = r.packages || '';
            // Подсвечиваем найденное ПО
            if (q && pkgs.toLowerCase().indexOf(q) !== -1) {{
              var regex = new RegExp('(' + q + ')', 'gi');
              pkgs = pkgs.replace(regex, '<mark>$1</mark>');
            }}
            html += '<tr>';
            html += '<td>' + escapeHtml(displayName) + '</td>';
            html += '<td>' + escapeHtml(r.cve) + kev + '</td>';
            html += '<td>' + escapeHtml(r.severity || '') + '</td>';
            html += '<td class="packages-cell">' + pkgs + '</td>';
            html += '<td>' + escapeHtml(r.cvss3 || '') + '</td>';
            html += '</tr>';
          }}
          html += '</tbody></table>';
          html += '<p class="small" style="margin-top:8px;">Для печати только этого блока используйте кнопку «Печать (только результаты)» выше.</p>';
          html += '</div>';
          container.innerHTML = html;
        }};

        window.clearSoftwareFilter = function() {{
          var input = document.getElementById("softwareInput");
          if (input) input.value = "";
          var container = document.getElementById("softwareResults");
          if (container) container.innerHTML = "";
        }};

        window.filterByAsset = function() {{
          var input = document.getElementById("assetInput");
          if (!input) return;
          var q = (input.value || "").trim().toLowerCase();
          var container = document.getElementById("assetResults");
          if (!container) return;
          container.innerHTML = "";
          if (!q) return;

          var matchedVuln = [];
          var matchedPass = [];
          var matchedAudit = [];

          function matchesQuery(assetInfo) {{
            if (!assetInfo) return false;
            var searchText = (assetInfo.display_name || '') + ' ' + 
                            (assetInfo.ip || '') + ' ' + 
                            (assetInfo.fqdn || '') + ' ' + 
                            (assetInfo.hostname || '') + ' ' +
                            (assetInfo.asset_name || '');
            return searchText.toLowerCase().indexOf(q) !== -1;
          }}

          for (var i = 0; i < vulnData.length; i++) {{
            var row = vulnData[i];
            if (matchesQuery(row.asset_info)) matchedVuln.push(row);
          }}
          for (var j = 0; j < passData.length; j++) {{
            var prow = passData[j];
            if (matchesQuery(prow.asset_info)) matchedPass.push(prow);
          }}
          for (var k = 0; k < auditData.length; k++) {{
            var arow = auditData[k];
            if (matchesQuery(arow.asset_info)) matchedAudit.push(arow);
          }}

          var titleAsset = '';
          var assetInfo = null;
          if (matchedVuln.length) {{
            var r0 = matchedVuln[0];
            assetInfo = r0.asset_info;
            titleAsset = getAssetDisplayName(assetInfo);
          }} else if (matchedPass.length) {{
            var r1 = matchedPass[0];
            assetInfo = r1.asset_info;
            titleAsset = getAssetDisplayName(assetInfo);
          }} else if (matchedAudit.length) {{
            var r2 = matchedAudit[0];
            assetInfo = r2.asset_info;
            titleAsset = getAssetDisplayName(assetInfo);
          }} else {{
            titleAsset = q;
          }}

          var html = '';
          html += '<div class="card asset-detail">';
          html += '<h2 class="section-title">Актив: ' + escapeHtml(titleAsset) + '</h2>';
          
          // Детали актива
          if (assetInfo) {{
            var ip = assetInfo.ip || '';
            if (ip && ip !== titleAsset && !titleAsset.includes(ip)) {{
              html += '<div class="asset-details">IP: ' + escapeHtml(ip) + '</div>';
            }}
          }}

          // Уязвимости
          html += '<h3>Уязвимости</h3>';
          if (!matchedVuln.length) {{
            html += '<p class="muted small">Данных по уязвимостям нет.</p>';
          }} else {{
            html += '<table><thead><tr>'
                 + '<th>CVE/BDU</th>'
                 + '<th>Уровень</th>'
                 + '<th>Уязвимое ПО</th>'
                 + '<th>CVSS3</th>'
                 + '</tr></thead><tbody>';
            for (var i2 = 0; i2 < matchedVuln.length; i2++) {{
              var v = matchedVuln[i2];
              var kev2 = String(v.kev).toLowerCase() === 'true' ? ' (KEV)' : '';
              var pk2 = v.packages || '';
              html += '<tr>';
              html += '<td>' + escapeHtml(v.cve) + kev2 + '</td>';
              html += '<td>' + escapeHtml(v.severity || '') + '</td>';
              html += '<td class="packages-cell">' + escapeHtml(pk2) + '</td>';
              html += '<td>' + escapeHtml(v.cvss3 || '') + '</td>';
              html += '</tr>';
            }}
            html += '</tbody></table>';
          }}

          // Пароли с возможностью скрытия
          html += '<h3 style="margin-top:16px;">Подбор паролей</h3>';
          if (!matchedPass.length) {{
            html += '<p class="muted small">Подобранных паролей не обнаружено.</p>';
          }} else {{
            html += '<table><thead><tr>'
                 + '<th>Сервис</th>'
                 + '<th>Порт</th>'
                 + '<th>Логин</th>'
                 + '<th>Пароль</th>'
                 + '<th class="no-print">Действия</th>'
                 + '</tr></thead><tbody>';
            for (var p2 = 0; p2 < matchedPass.length; p2++) {{
              var pr = matchedPass[p2];
              var pwdId = 'pwd-' + p2;
              var pwdVal = escapeHtml(pr.password || '');
              html += '<tr>';
              html += '<td>' + escapeHtml(pr.service || '') + '</td>';
              html += '<td>' + escapeHtml(pr.port || '') + '</td>';
              html += '<td>' + escapeHtml(pr.login || '') + '</td>';
              html += '<td class="password-cell">'
                   + '<span id="' + pwdId + '" class="hidden-password">' + pwdVal + '</span>'
                   + '</td>';
              html += '<td class="no-print">'
                   + '<button onclick="togglePassword(\\'' + pwdId + '\\', this)" '
                   + 'class="show-password-btn">Показать</button>'
                   + '</td>';
              html += '</tr>';
            }}
            html += '</tbody></table>';
          }}

          // Аудит с детализацией правил
          html += '<h3 style="margin-top:16px;">Аудит конфигурации</h3>';
          if (!matchedAudit.length) {{
            html += '<p class="muted small">Данных аудита нет.</p>';
          }} else {{
            // Статистика
            var passed = 0, failed = 0;
            for (var a = 0; a < matchedAudit.length; a++) {{
              if ((matchedAudit[a].result || '').toLowerCase() === 'passed') passed++;
              else failed++;
            }}
            html += '<p class="small">Всего проверок: ' + matchedAudit.length + ', Пройдено: ' + passed + ', Не пройдено: ' + failed + '</p>';
            
            // Таблица с правилами
            html += '<table><thead><tr>'
                 + '<th>Правило</th>'
                 + '<th>Результат</th>'
                 + '<th class="print-hide">Группа</th>'
                 + '<th class="print-hide">Сообщения</th>'
                 + '</tr></thead><tbody>';
            // Сортируем: сначала не пройденные
            matchedAudit.sort(function(a, b) {{
              var aRes = (a.result || '').toLowerCase();
              var bRes = (b.result || '').toLowerCase();
              return (aRes === 'passed' ? 1 : 0) - (bRes === 'passed' ? 1 : 0);
            }});
            
            for (var a2 = 0; a2 < matchedAudit.length; a2++) {{
              var ar = matchedAudit[a2];
              var res = (ar.result || '').toLowerCase();
              var resMeta = getAuditResultMeta(res);
              var msgs = ar.failures || '';
              var ruleName = ar.name || '';
              if (ruleName.length > 80) ruleName = ruleName.substring(0, 77) + '...';
              
              html += '<tr>';
              html += '<td>' + escapeHtml(ruleName) + '</td>';
              html += '<td class="' + resMeta.cls + '">' + escapeHtml(resMeta.label) + '</td>';
              html += '<td class="print-hide">' + escapeHtml(ar.group || '') + '</td>';
              html += '<td class="print-hide">' + escapeHtml(msgs.substring(0, 100)) + (msgs.length > 100 ? '...' : '') + '</td>';
              html += '</tr>';
            }}
            html += '</tbody></table>';
          }}

          html += '<p class="small" style="margin-top:8px;">Для печати только этой карточки используйте кнопку «Печать (только актив)» выше.</p>';
          html += '</div>';
          container.innerHTML = html;
        }};

        window.clearAssetFilter = function() {{
          var input = document.getElementById("assetInput");
          if (input) input.value = "";
          var container = document.getElementById("assetResults");
          if (container) container.innerHTML = "";
        }};
      }})();
    </script>
  </div></body></html>"""
    )

    return "\n".join(parts)


def build_cve_query_report_html(
    cve: str,
    vuln_rows: List[Dict[str, str]],
    pass_summary,
    audit_summary,
) -> str:
    """Сформировать отдельный HTML-отчёт по конкретной уязвимости."""
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cve_upper = cve.strip().upper()

    def esc(s: str) -> str:
        return html.escape(str(s))

    # Считаем активы, где встретилась данная уязвимость
    assets: Dict[str, Dict[str, object]] = {}
    asset_info_map: Dict[str, Dict[str, str]] = {}
    for r in vuln_rows:
        name = (r.get("Name") or "").upper()
        if cve_upper not in name:
            continue
        asset_id = normalize_ip(r)
        if asset_id not in assets:
            assets[asset_id] = {"count": 0, "sev": Counter()}
            asset_info_map[asset_id] = get_asset_info(r)
        assets[asset_id]["count"] = int(assets[asset_id]["count"]) + 1  # type: ignore[assignment]
        sev = (r.get("Severity") or "").lower()
        if sev:
            assets[asset_id]["sev"][sev] += 1  # type: ignore[index]

    parts: List[str] = []
    parts.append(
        f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Отчёт по уязвимости {esc(cve)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0b1020; color:#e5e9f0; margin:0; padding:0; }}
    .container {{ max-width: 1100px; margin: 0 auto; padding: 24px 24px 40px; }}
    h1, h2, h3 {{ color:#eceff4; }}
    .card {{ background:#151a30; border-radius:12px; padding:16px 20px; margin-bottom:18px; box-shadow:0 8px 24px rgba(0,0,0,0.35); }}
    table {{ width:100%; border-collapse:collapse; margin-top:8px; font-size:13px; }}
    th, td {{ padding:6px 8px; border-bottom:1px solid #1f2937; text-align:left; }}
    th {{ background:#111827; }}
    .muted {{ color:#9ca3af; font-size:12px; }}
    .small {{ font-size:12px; }}
    .asset-display {{ font-weight:600; }}
    .asset-details {{ font-size:11px; color:#9ca3af; margin-top:2px; }}
    .packages-cell {{ max-width: 300px; word-wrap: break-word; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Отчёт по уязвимости {esc(cve)}</h1>
    <p class="muted">Сформировано: {esc(now)}</p>
"""
    )

    if not assets:
        parts.append(
            '<div class="card"><p class="muted">Указанная уязвимость в данных не обнаружена.</p></div>'
        )
    else:
        total_occurrences = sum(int(info["count"]) for info in assets.values())
        parts.append('<div class="card">')
        parts.append(
            f"<h2>Найдена на {len(assets)} актив(ах), всего срабатываний: {total_occurrences}</h2>"
        )
        parts.append(
            "<table><thead><tr>"
            "<th>Актив</th>"
            "<th>Количество срабатываний</th>"
            "<th>По уровням</th>"
            "<th>Аудит</th>"
            "<th>Подбор паролей</th>"
            "</tr></thead><tbody>"
        )
        for asset_id in sorted(assets.keys()):
            info = assets[asset_id]
            count = int(info["count"])
            sev_counter: Counter = info["sev"]  # type: ignore[assignment]
            asset_info = asset_info_map.get(asset_id, {})
            display_name = asset_info.get('display_name', asset_id)

            # Аудит
            a_stats = audit_summary["per_asset"].get(asset_id)
            if a_stats:
                p = a_stats["passed"]
                t = a_stats["total"]
                audit_txt = f"{p}/{t} ({percent(p, t)}%)"
            else:
                audit_txt = "нет данных"

            # Подбор паролей
            pwd_count = pass_summary["with_password"].get(asset_id, 0)
            if pwd_count:
                pwd_txt = f"{pwd_count} уч. записей"
            else:
                pwd_txt = "нет"

            sev_parts = []
            for level, c in sev_counter.most_common():
                label = level or "unknown"
                sev_parts.append(f"{label}: {c}")

            parts.append(
                "<tr>"
                f"<td><div class=\"asset-display\">{esc(display_name)}</div>"
            )
            
            # Добавляем детали актива
            # В строке ~1733 (внутри цикла for asset_id in sorted(assets.keys())):
            ip = asset_info.get('ip', '')
            if ip and ip != display_name and ip not in display_name:
                parts.append(f'<div class="asset-details">IP: {ip}</div>')
            
            parts.append("</td>"
                f"<td>{count}</td>"
                f"<td>{esc(', '.join(sev_parts) if sev_parts else '-')}</td>"
                f"<td>{esc(audit_txt)}</td>"
                f"<td>{esc(pwd_txt)}</td>"
                "</tr>"
            )

        parts.append("</tbody></table>")
        parts.append("</div>")

    parts.append("</div></body></html>")
    return "\n".join(parts)


def build_asset_query_report_html(
    asset: str,
    vuln_rows: List[Dict[str, str]],
    pass_rows: List[Dict[str, str]],
    audit_rows: List[Dict[str, str]],
) -> str:
    """Сформировать отдельный HTML-отчёт по конкретному активу."""
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    needle = asset.strip().lower()

    def esc(s: str) -> str:
        return html.escape(str(s))

    # Функция для проверки совпадения актива
    def asset_matches(row: Dict[str, str]) -> bool:
        asset_info = get_asset_info(row)
        search_text = (asset_info.get('display_name', '') + ' ' + 
                      asset_info.get('ip', '') + ' ' + 
                      asset_info.get('fqdn', '') + ' ' + 
                      asset_info.get('hostname', '') + ' ' +
                      asset_info.get('asset_name', '')).lower()
        return needle in search_text

    related_vulns = [r for r in vuln_rows if asset_matches(r)]
    related_pass = [r for r in pass_rows if asset_matches(r)]
    related_audit = [r for r in audit_rows if asset_matches(r)]

    # Получаем информацию об активе из первой найденной строки
    asset_info = None
    for row_list in [related_vulns, related_pass, related_audit]:
        if row_list:
            asset_info = get_asset_info(row_list[0])
            break
    
    if not asset_info:
        asset_info = {"display_name": asset}

    display_name = asset_info.get('display_name', asset)

    # Уязвимости
    sev_counter: Counter = Counter()
    for r in related_vulns:
        sev = (r.get("Severity") or "").lower()
        if sev:
            sev_counter[sev] += 1

    # Пароли
    compromised = 0
    for r in related_pass:
        pwd = r.get("Пароль") or r.get("Password") or ""
        if pwd.strip():
            compromised += 1

    # Аудит
    passed = sum(1 for r in related_audit if (r.get("Result") or "").lower() == "passed")
    total_checks = len(related_audit)
    failed = total_checks - passed

    parts: List[str] = []
    parts.append(
        f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Отчёт по активу {esc(asset)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0b1020; color:#e5e9f0; margin:0; padding:0; }}
    .container {{ max-width: 1100px; margin: 0 auto; padding: 24px 24px 40px; }}
    h1, h2, h3 {{ color:#eceff4; }}
    .card {{ background:#151a30; border-radius:12px; padding:16px 20px; margin-bottom:18px; box-shadow:0 8px 24px rgba(0,0,0,0.35); }}
    .muted {{ color:#9ca3af; font-size:12px; }}
    .small {{ font-size:12px; }}
    .grid {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(260px,1fr)); gap:16px; }}
    .asset-display {{ font-weight:600; font-size:18px; margin-bottom:8px; }}
    .asset-details {{ font-size:12px; color:#9ca3af; margin-bottom:16px; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Отчёт по активу</h1>
    <p class="muted">Сформировано: {esc(now)}</p>
"""
    )

    parts.append('<div class="card">')
    parts.append(f'<div class="asset-display">{esc(display_name)}</div>')
    
    # Детали актива
    ip = asset_info.get('ip', '')
    if ip and ip != display_name and ip not in display_name:
        parts.append(f'<div class="asset-details">IP: {ip}</div>')
    
    parts.append("<h2>Краткая сводка</h2>")
    parts.append('<div class="grid">')

    parts.append("<div>")
    parts.append("<h3>Уязвимости</h3>")
    parts.append(f"<p class=\"small\">Всего записей: {len(related_vulns)}</p>")
    if sev_counter:
        parts.append("<ul class=\"small\">")
        for level, count in sev_counter.most_common():
            parts.append(f"<li>{esc(level)}: {count}</li>")
        parts.append("</ul>")
    else:
        parts.append('<p class="muted small">Данных по уязвимостям нет.</p>')
    parts.append("</div>")

    parts.append("<div>")
    parts.append("<h3>Подбор паролей</h3>")
    parts.append(f"<p class=\"small\">Всего проверенных учётных записей: {len(related_pass)}</p>")
    parts.append(f"<p class=\"small\">Найдено паролей: {compromised}</p>")
    if compromised == 0:
        parts.append('<p class="muted small">Подобранных паролей не обнаружено.</p>')
    parts.append("</div>")

    parts.append("<div>")
    parts.append("<h3>Аудит конфигурации</h3>")
    parts.append(f"<p class=\"small\">Проверок всего: {total_checks}</p>")
    parts.append(f"<p class=\"small\">Пройдено: {passed}</p>")
    parts.append(f"<p class=\"small\">Не пройдено: {failed}</p>")
    if total_checks:
        parts.append(
            f"<p class=\"small\">Соответствие: {percent(passed, total_checks)}%</p>"
        )
    else:
        parts.append('<p class="muted small">Данных аудита нет.</p>')
    parts.append("</div>")

    parts.append("</div>")  # grid
    parts.append("</div>")  # card

    parts.append("</div></body></html>")
    return "\n".join(parts)


def build_vuln_diff_report_html(
    before_rows: List[Dict[str, str]],
    after_rows: List[Dict[str, str]],
    audit_before_rows: List[Dict[str, str]] | None = None,
    audit_after_rows: List[Dict[str, str]] | None = None,
    title: str = "Дифференциальный отчёт по уязвимостям",
) -> str:
    """HTML-отчёт: сравнение уязвимостей до/после."""
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def esc(s: str) -> str:
        return html.escape(str(s))

    # Индексация уязвимостей по ключу (актив + идентификатор)
    def key_for_row(r: Dict[str, str]) -> Tuple[str, str]:
        asset_id = normalize_ip(r)
        name = r.get("Name") or ""
        return asset_id, name

    before_map: Dict[Tuple[str, str], Dict[str, str]] = {}
    after_map: Dict[Tuple[str, str], Dict[str, str]] = {}
    asset_info_map: Dict[str, Dict[str, str]] = {}

    for r in before_rows:
        key = key_for_row(r)
        before_map[key] = r
        asset_id = key[0]
        if asset_id not in asset_info_map:
            asset_info_map[asset_id] = get_asset_info(r)
    
    for r in after_rows:
        key = key_for_row(r)
        after_map[key] = r
        asset_id = key[0]
        if asset_id not in asset_info_map:
            asset_info_map[asset_id] = get_asset_info(r)

    before_keys = set(before_map.keys())
    after_keys = set(after_map.keys())

    closed_keys = sorted(before_keys - after_keys)
    new_keys = sorted(after_keys - before_keys)

    total_before = len(before_keys)
    total_after = len(after_keys)
    closed_count = len(closed_keys)
    new_count = len(new_keys)
    closed_percent = percent(closed_count, total_before)

    before_summary = summarize_vulns(before_rows)
    after_summary = summarize_vulns(after_rows)
    audit_before_rows = audit_before_rows or []
    audit_after_rows = audit_after_rows or []
    audit_diff_enabled = bool(audit_before_rows and audit_after_rows)
    audit_before_json = json.dumps(build_audit_js_rows(audit_before_rows), ensure_ascii=False)
    audit_after_json = json.dumps(build_audit_js_rows(audit_after_rows), ensure_ascii=False)

    parts: List[str] = []
    parts.append(
        f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>{esc(title)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0b1020; color:#e5e9f0; margin:0; padding:0; }}
    .container {{ max-width: 1200px; margin: 0 auto; padding: 24px 24px 40px; }}
    h1, h2, h3 {{ color:#eceff4; }}
    .card {{ background:#151a30; border-radius:12px; padding:16px 20px; margin-bottom:18px; box-shadow:0 8px 24px rgba(0,0,0,0.35); }}
    .grid {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(260px,1fr)); gap:16px; }}
    .muted {{ color:#9ca3af; font-size:12px; }}
    .small {{ font-size:12px; }}
    table {{ width:100%; border-collapse:collapse; margin-top:8px; font-size:13px; }}
    th, td {{ padding:6px 8px; border-bottom:1px solid #1f2937; text-align:left; }}
    th {{ background:#111827; }}
    .bar-bg {{ width:100%; height:12px; border-radius:999px; background:#111827; overflow:hidden; margin-top:4px; }}
    .bar-fill {{ height:100%; background:#16a34a; }}
    .no-print {{}}
    .password-cell {{ display:flex; align-items:center; gap:8px; }}
    .hidden-password {{ filter:blur(4px); user-select:none; }}
    .show-password-btn {{ padding:2px 6px; font-size:11px; border-radius:4px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer; }}
    .asset-display {{ font-weight:600; }}
    .asset-details {{ font-size:11px; color:#9ca3af; margin-top:2px; }}
    .packages-cell {{ max-width: 300px; word-wrap: break-word; }}
    
    /* Стили для печати */
    @media print {{
      body {{ background:#ffffff; color:#000000; font-size:10pt; }}
      .no-print {{ display:none !important; }}
      .card {{ box-shadow:none; border-radius:0; background:#ffffff; color:#000000; page-break-inside:avoid; }}
      .container {{ padding:10px; max-width:100%; }}
      table {{ font-size:9pt; page-break-inside:avoid; }}
      th, td {{ padding:3px 4px; }}
      h1, h2, h3 {{ color:#000000; }}
      .packages-cell {{ max-width: 200px; word-wrap: break-word; }}
      
      /* Скрываем кнопки показа паролей при печати */
      .show-password-btn {{ display:none !important; }}
      .hidden-password {{ filter:none !important; }}
      
      /* Скрываем ненужные колонки при печати */
      .print-hide {{ display:none !important; }}
      
      /* Режимы печати */
      body.print-summary .detail-section {{ display:none !important; }}
      body.print-full .summary-section,
      body.print-full .detail-section {{ display:block !important; }}
      body.print-audit-diff-only .card:not(#auditDiffResults > .card) {{ display:none !important; }}
      body.print-passwords-hidden .hidden-password {{ filter:blur(4px) !important; }}
      body.print-passwords-visible .hidden-password {{ filter:none !important; }}
      
      .asset-details {{ color:#666666; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <h1>{esc(title)}</h1>
    <p class="muted">Сформировано: {esc(now)}</p>
    <div class="no-print" style="margin:8px 0 16px; display:flex; gap:8px; flex-wrap:wrap;">
      <button onclick="printSummary()" style="padding:6px 12px; border-radius:6px; border:none; background:#059669; color:white; cursor:pointer;">
        Печать (краткий) - только статистика
      </button>
      <button onclick="printFull()" style="padding:6px 12px; border-radius:6px; border:none; background:#2563eb; color:white; cursor:pointer;">
        Печать (полный) - все детали
      </button>
    </div>
"""
    )
    parts[-1] = parts[-1].replace(
        '.packages-cell { max-width: 300px; word-wrap: break-word; }',
        '.packages-cell { max-width: 300px; word-wrap: break-word; }\n'
        '    td.audit-passed, span.audit-passed { color:#bbf7d0 !important; background:rgba(22,163,74,0.28) !important; font-weight:700; }\n'
        '    td.audit-failed, span.audit-failed { color:#fecaca !important; background:rgba(185,28,28,0.28) !important; font-weight:700; }\n'
        '    td.audit-neutral, span.audit-neutral { color:#d1d5db !important; background:rgba(107,114,128,0.28) !important; font-weight:700; }\n'
        '    .audit-row-passed td { background:rgba(22,163,74,0.16) !important; }\n'
        '    .audit-row-failed td { background:rgba(185,28,28,0.16) !important; }\n'
        '    .audit-row-neutral td { background:rgba(107,114,128,0.16) !important; }\n'
        '    .audit-row-matched td:first-child { box-shadow: inset 3px 0 0 #f59e0b; }'
    )

    # Сводка
    parts.append('<div class="card summary-section">')
    parts.append("<h2>Сводка по уязвимостям</h2>")
    parts.append('<div class="grid">')
    parts.append(
        f"<div><p class=\"small\">Уникальных уязвимостей (до): <strong>{total_before}</strong></p>"
        f"<p class=\"small\">Уникальных уязвимостей (после): <strong>{total_after}</strong></p></div>"
    )
    parts.append(
        f"<div><p class=\"small\">Закрыто уязвимостей: <strong>{closed_count}</strong> из {total_before} "
        f"({closed_percent}%)</p>"
        '<div class="bar-bg"><div class="bar-fill" style="width: '
        f"{closed_percent}%"
        ';"></div></div></div>'
    )
    parts.append(
        f"<div><p class=\"small\">Новые уязвимости: <strong>{new_count}</strong></p></div>"
    )
    parts.append("</div>")

    # По уровням критичности (до / после)
    parts.append('<div class="detail-section" style="margin-top:16px;">')
    parts.append("<h3>Распределение по уровням (до / после)</h3>")
    parts.append('<table><thead><tr><th>Уровень</th><th>До</th><th>После</th></tr></thead><tbody>')
    for level in ("critical", "high", "medium", "low", "info"):
        b = before_summary["severity_counts"].get(level, 0)
        a = after_summary["severity_counts"].get(level, 0)
        if not (b or a):
            continue
        parts.append(
            f"<tr><td>{esc(level)}</td><td>{b}</td><td>{a}</td></tr>"
        )
    parts.append("</tbody></table>")
    parts.append("</div>")
    parts.append("</div>")  # card

    # Источники данных
    diff_source_groups = [
        ("Уязвимости до", before_rows),
        ("Уязвимости после", after_rows),
        ("Аудит до", audit_before_rows),
        ("Аудит после", audit_after_rows),
    ]
    rendered_source_groups = []
    for label, rows in diff_source_groups:
        source_files = sorted(
            {
                item.get("_source_file", "")
                for item in rows
                if item.get("_source_file")
            }
        )
        if source_files:
            rendered_source_groups.append((label, source_files))

    if rendered_source_groups:
        parts.append('<div class="card summary-section">')
        parts.append('<h2 class="section-title">Источники данных</h2>')
        total_source_files = sum(len(source_files) for _, source_files in rendered_source_groups)
        parts.append(
            f'<p class="small muted" style="margin-top:0;">Всего источников: {total_source_files}</p>'
        )
        parts.append('<div style="max-height: 260px; overflow-y: auto;">')
        parts.append('<table><thead><tr><th>Тип</th><th>Файл</th></tr></thead><tbody>')
        for label, source_files in rendered_source_groups:
            for source in source_files:
                parts.append(
                    f'<tr><td style="white-space:nowrap;">{esc(label)}</td><td>{esc(source)}</td></tr>'
                )
        parts.append('</tbody></table>')
        parts.append('</div>')
        parts.append('</div>')

    # Поиск по правилам аудита до/после
    parts.append('<div class="card detail-section no-print">')
    parts.append('<h2>Поиск по правилу аудита (до/после)</h2>')
    if audit_diff_enabled:
        parts.append('<p class="small">Введите имя правила, группу, часть сообщения или конкретное значение из выгрузки, чтобы сравнить результаты аудита между отчётами "до" и "после".</p>')
        parts.append(
            '<div style="margin-top:8px; display:flex; flex-wrap:wrap; gap:8px;">'
            '<input id="auditDiffRuleInput" type="text" placeholder="ssh, sudo, passwd, порт, 22" '
            'style="flex:1 1 240px; min-width:220px; padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;" />'
            '<select id="auditDiffChangeInput" style="padding:6px 8px; border-radius:6px; border:1px solid #374151; background:#020617; color:#e5e9f0;">'
            '<option value="">Все результаты</option>'
            '<option value="changed">Только изменения</option>'
            '<option value="became_passed">Стало passed</option>'
            '<option value="became_failed">Стало not_passed</option>'
            '<option value="only_before">Только в "до"</option>'
            '<option value="only_after">Только в "после"</option>'
            '</select>'
            '<button onclick="filterAuditDiffRule()" '
            'style="padding:6px 12px; border-radius:6px; border:none; background:#d97706; color:white; cursor:pointer;">Найти правило</button>'
            '<button onclick="clearAuditDiffRuleFilter()" '
            'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Очистить</button>'
            '<button onclick="printAuditDiffResults()" '
            'style="padding:6px 12px; border-radius:6px; border:1px solid #4b5563; background:transparent; color:#e5e9f0; cursor:pointer;">Печать (только результаты)</button>'
            '</div>'
        )
    else:
        parts.append('<p class="muted small">Для сравнения правил аудита в дифф-отчёте нужно передать оба набора аудита: "до" и "после".</p>')
    parts.append('</div>')
    parts.append('<div id="auditDiffResults"></div>')

    if audit_diff_enabled:
        def audit_key(row: Dict[str, str]) -> Tuple[str, str, str]:
            return normalize_ip(row), row.get("Name") or "", row.get("Group") or ""

        audit_before_map: Dict[Tuple[str, str, str], Dict[str, str]] = {}
        audit_after_map: Dict[Tuple[str, str, str], Dict[str, str]] = {}
        audit_asset_info_map: Dict[str, Dict[str, str]] = {}

        for row in audit_before_rows:
            key = audit_key(row)
            audit_before_map[key] = row
            if key[0] not in audit_asset_info_map:
                audit_asset_info_map[key[0]] = get_asset_info(row)

        for row in audit_after_rows:
            key = audit_key(row)
            audit_after_map[key] = row
            if key[0] not in audit_asset_info_map:
                audit_asset_info_map[key[0]] = get_asset_info(row)

        asset_rule_keys: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)
        for key in sorted(set(audit_before_map.keys()) | set(audit_after_map.keys())):
            asset_rule_keys[key[0]].append(key)

        state_order = {
            "became_failed": 0,
            "only_after": 1,
            "changed": 2,
            "only_before": 3,
            "became_passed": 4,
            "same": 5,
        }

        parts.append('<div class="card detail-section">')
        parts.append('<h2>Аудит по активам (до/после)</h2>')
        parts.append('<p class="small">Ниже показан полный аудит по каждому активу: результаты "до", результаты "после" и признак изменения.</p>')

        for asset_id in sorted(
            asset_rule_keys.keys(),
            key=lambda aid: (audit_asset_info_map.get(aid, {}).get("display_name", aid)).lower(),
        ):
            asset_info = audit_asset_info_map.get(asset_id, {"display_name": asset_id})
            display_name = asset_info.get("display_name", asset_id)
            parts.append('<div style="margin-top:18px; padding-top:14px; border-top:1px solid #1f2937;">')
            parts.append(f'<div class="asset-display">{esc(display_name)}</div>')
            ip = asset_info.get("ip", "")
            if ip and ip != display_name and ip not in display_name:
                parts.append(f'<div class="asset-details">IP: {esc(ip)}</div>')

            rows_for_asset = []
            for key in asset_rule_keys[asset_id]:
                before_row = audit_before_map.get(key)
                after_row = audit_after_map.get(key)
                state = audit_diff_state(before_row, after_row)
                rows_for_asset.append(
                    {
                        "name": key[1],
                        "group": key[2],
                        "before_result_raw": (before_row or {}).get("Result") or "",
                        "before_result": audit_result_label((before_row or {}).get("Result") or ""),
                        "after_result_raw": (after_row or {}).get("Result") or "",
                        "after_result": audit_result_label((after_row or {}).get("Result") or ""),
                        "before_failures": (before_row or {}).get("FailureMessages") or "",
                        "after_failures": (after_row or {}).get("FailureMessages") or "",
                        "state": state,
                        "state_label": audit_state_label(state),
                    }
                )

            rows_for_asset.sort(
                key=lambda item: (
                    state_order.get(str(item["state"]), 9),
                    str(item["group"]).lower(),
                    str(item["name"]).lower(),
                )
            )

            parts.append('<table><thead><tr><th>Правило</th><th>Результат до</th><th>Результат после</th><th>Группа</th><th>Сообщение до</th><th>Сообщение после</th><th>Изменение</th></tr></thead><tbody>')
            for row in rows_for_asset:
                effective_result = str(row["after_result_raw"] or row["before_result_raw"])
                row_class = audit_row_class(effective_result)

                parts.append(
                    f'<tr class="{row_class}">'
                    f'<td>{esc(row["name"])}</td>'
                    f'<td class="{audit_result_class(str(row["before_result_raw"]))}">{esc(row["before_result"])}</td>'
                    f'<td class="{audit_result_class(str(row["after_result_raw"]))}">{esc(row["after_result"])}</td>'
                    f'<td>{esc(row["group"])}</td>'
                    f'<td>{esc(row["before_failures"])}</td>'
                    f'<td>{esc(row["after_failures"])}</td>'
                    f'<td>{esc(row["state_label"])}</td>'
                    '</tr>'
                )
            parts.append('</tbody></table>')
            parts.append('</div>')

        parts.append('</div>')

    # Новые уязвимости (перемещен наверх)
    parts.append('<div class="card detail-section">')
    parts.append("<h2>Новые уязвимости</h2>")
    if not new_keys:
        parts.append('<p class="muted">Новых уязвимостей в отчёте «после» не обнаружено.</p>')
    else:
        parts.append(
            "<p class=\"small\">Уязвимости, которые отсутствовали в исходном отчёте, "
            "но появились в отчёте «после исправлений».</p>"
        )
        parts.append(
            "<table><thead><tr>"
            "<th>Актив</th>"
            "<th>CVE/BDU</th>"
            "<th>Уровень</th>"
            '<th class="print-hide">Уязвимое ПО</th>'
            "<th>Дата обнаружения (новая)</th>"
            "</tr></thead><tbody>"
        )
        for asset_id, name in new_keys:
            r = after_map[(asset_id, name)]
            asset_info = asset_info_map.get(asset_id, {})
            display_name = asset_info.get('display_name', asset_id)
            pkgs = r.get("RelatedPackages") or ""
            parts.append(
                "<tr>"
                f"<td><div class=\"asset-display\">{esc(display_name)}</div>"
            )
            
            # Добавляем детали актива - ИСПРАВЛЕНО: используем оператор 'in' вместо .includes()
            ip = asset_info.get('ip', '')
            if ip and ip != display_name and ip not in display_name:
                parts.append(f'<div class="asset-details">IP: {ip}</div>')
            
            parts.append("</td>"
                f"<td>{esc(name)}</td>"
                f"<td>{esc((r.get('Severity') or '').lower())}</td>"
                f'<td class="print-hide packages-cell">{esc(pkgs)}</td>'
                f"<td>{esc(r.get('DetectedAt') or '')}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")
    parts.append("</div>")

    # Закрытые уязвимости (перемещен вниз)
    parts.append('<div class="card detail-section">')
    parts.append("<h2>Закрытые уязвимости</h2>")
    if not closed_keys:
        parts.append('<p class="muted">Закрытых уязвимостей не обнаружено.</p>')
    else:
        parts.append(
            "<p class=\"small\">Ниже перечислены уязвимости, которые присутствовали в исходном отчёте, "
            "но отсутствуют в отчёте «после исправлений».</p>"
        )
        parts.append(
            "<table><thead><tr>"
            "<th>Актив</th>"
            "<th>CVE/BDU</th>"
            "<th>Уровень</th>"
            '<th class="print-hide">Уязвимое ПО</th>'
            "<th>Дата обнаружения (изначально)</th>"
            "</tr></thead><tbody>"
        )
        for asset_id, name in closed_keys:
            r = before_map[(asset_id, name)]
            asset_info = asset_info_map.get(asset_id, {})
            display_name = asset_info.get('display_name', asset_id)
            pkgs = r.get("RelatedPackages") or ""
            parts.append(
                "<tr>"
                f"<td><div class=\"asset-display\">{esc(display_name)}</div>"
            )
            
            # Добавляем детали актива - ИСПРАВЛЕНО: используем оператор 'in' вместо .includes()
            ip = asset_info.get('ip', '')
            if ip and ip != display_name and ip not in display_name:
                parts.append(f'<div class="asset-details">IP: {ip}</div>')
            
            parts.append("</td>"
                f"<td>{esc(name)}</td>"
                f"<td>{esc((r.get('Severity') or '').lower())}</td>"
                f'<td class="print-hide packages-cell">{esc(pkgs)}</td>'
                f"<td>{esc(r.get('DetectedAt') or '')}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")
    parts.append("</div>")

    # JavaScript для управления печати
    parts.append(
        f"""
    <script>
      var auditBeforeData = {audit_before_json};
      var auditAfterData = {audit_after_json};
"""
    )
    parts.append(
        """
      function setPrintMode(mode) {
        document.body.classList.remove('print-summary', 'print-full', 'print-audit-diff-only', 'print-passwords-hidden', 'print-passwords-visible');
        if (mode) {
          document.body.classList.add(mode);
        }
      }

      window.onafterprint = function() {
        setPrintMode(null);
      };

      window.printSummary = function() {
        setPrintMode('print-summary');
        window.print();
      };

      window.printFull = function() {
        setPrintMode('print-full');
        window.print();
      };

      window.printAuditDiffResults = function() {
        setPrintMode('print-audit-diff-only');
        window.print();
      };

      window.printWithHiddenPasswords = function() {
        setPrintMode('print-passwords-hidden');
        window.print();
      };

      window.printWithVisiblePasswords = function() {
        setPrintMode('print-passwords-visible');
        window.print();
      };

      function getAssetDisplayName(assetInfo) {
        if (!assetInfo) return "UNKNOWN_ASSET";
        return assetInfo.display_name || assetInfo.asset_id || "UNKNOWN_ASSET";
      }

      function escapeHtml(str) {
        if (str === null || str === undefined) return "";
        return String(str)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;");
      }

      function getAuditResultMeta(result) {
        var value = String(result || '').toLowerCase();
        if (value === 'passed') {
          return { label: 'Пройдено', cls: 'audit-passed' };
        }
        if (value === 'not_passed') {
          return { label: 'Не пройдено', cls: 'audit-failed' };
        }
        if (value === 'not_reproducible' || value === 'non_reproducible' || value === 'not_reproduced' || value === 'невоспроизводимо' || value === 'не воспроизводимо') {
          return { label: 'Не воспроизводимо', cls: 'audit-neutral' };
        }
        return { label: result || '-', cls: 'audit-neutral' };
      }

      function getAuditRowClass(result) {
        var value = String(result || '').toLowerCase();
        if (value === 'passed') return 'audit-row-passed';
        if (value === 'not_passed') return 'audit-row-failed';
        if (value === 'not_reproducible' || value === 'non_reproducible' || value === 'not_reproduced' || value === 'невоспроизводимо' || value === 'не воспроизводимо') {
          return 'audit-row-neutral';
        }
        return 'audit-row-neutral';
      }

      function getAuditStateLabel(state) {
        var mapping = {
          same: 'Без изменений',
          changed: 'Изменено',
          became_passed: 'Стало пройдено',
          became_failed: 'Стало не пройдено',
          only_before: 'Только в до',
          only_after: 'Только в после'
        };
        return mapping[state] || state || '-';
      }

      function getAuditDiffState(beforeRow, afterRow) {
        var beforeResult = beforeRow ? String(beforeRow.result || '').toLowerCase() : '';
        var afterResult = afterRow ? String(afterRow.result || '').toLowerCase() : '';
        if (beforeRow && afterRow) {
          if (beforeResult !== afterResult) {
            if (beforeResult !== 'passed' && afterResult === 'passed') return 'became_passed';
            if (beforeResult === 'passed' && afterResult !== 'passed') return 'became_failed';
            return 'changed';
          }
          return 'same';
        }
        if (beforeRow) return 'only_before';
        if (afterRow) return 'only_after';
        return 'same';
      }

      window.filterAuditDiffRule = function() {
        var input = document.getElementById("auditDiffRuleInput");
        var changeInput = document.getElementById("auditDiffChangeInput");
        var container = document.getElementById("auditDiffResults");
        if (!input || !changeInput || !container) return;

        var q = (input.value || "").trim().toLowerCase();
        var changeFilter = (changeInput.value || "").trim().toLowerCase();
        container.innerHTML = "";
        if (!q && !changeFilter) return;

        var beforeMap = {};
        var afterMap = {};
        var allKeys = {};

        for (var i = 0; i < auditBeforeData.length; i++) {
          var beforeRow = auditBeforeData[i];
          var beforeKey = (beforeRow.asset_id || "UNKNOWN_ASSET") + '||' + (beforeRow.name || '') + '||' + (beforeRow.group || '');
          beforeMap[beforeKey] = beforeRow;
          allKeys[beforeKey] = true;
        }

        for (var j = 0; j < auditAfterData.length; j++) {
          var afterRow = auditAfterData[j];
          var afterKey = (afterRow.asset_id || "UNKNOWN_ASSET") + '||' + (afterRow.name || '') + '||' + (afterRow.group || '');
          afterMap[afterKey] = afterRow;
          allKeys[afterKey] = true;
        }

        var matches = [];
        for (var key in allKeys) {
          if (!allKeys.hasOwnProperty(key)) continue;
          var beforeItem = beforeMap[key] || null;
          var afterItem = afterMap[key] || null;
          var probe = afterItem || beforeItem;
          if (!probe) continue;

          var hay = (
                    (probe.search_blob || '') + ' ' +
                    (beforeItem ? (beforeItem.search_blob || '') : '') + ' ' +
                    (afterItem ? (afterItem.search_blob || '') : '') + ' ' +
                    (probe.name || '') + ' ' + (probe.group || '') + ' ' +
                    (beforeItem ? (beforeItem.failures || '') : '') + ' ' +
                    (afterItem ? (afterItem.failures || '') : '')
                  ).toLowerCase();
          if (q && hay.indexOf(q) === -1) continue;

          var state = getAuditDiffState(beforeItem, afterItem);
          if (changeFilter) {
            if (changeFilter === 'changed') {
              if (!(state === 'changed' || state === 'became_passed' || state === 'became_failed' || state === 'only_before' || state === 'only_after')) continue;
            } else if (state !== changeFilter) {
              continue;
            }
          }

          matches.push({
            asset_id: probe.asset_id || "UNKNOWN_ASSET",
            asset_info: probe.asset_info || {},
            name: probe.name || '',
            group: probe.group || '',
            before_result: beforeItem ? (beforeItem.result || '') : '',
            after_result: afterItem ? (afterItem.result || '') : '',
            before_failures: beforeItem ? (beforeItem.failures || '') : '',
            after_failures: afterItem ? (afterItem.failures || '') : '',
            state: state
          });
        }

        if (!matches.length) {
          container.innerHTML = '<div class="card"><p class="muted">Совпадений по правилу аудита в сравнении не найдено.</p></div>';
          return;
        }

        matches.sort(function(a, b) {
          var stateOrder = {became_failed: 0, only_after: 1, changed: 2, only_before: 3, became_passed: 4, same: 5};
          if ((stateOrder[a.state] || 9) !== (stateOrder[b.state] || 9)) return (stateOrder[a.state] || 9) - (stateOrder[b.state] || 9);
          var aAsset = getAssetDisplayName(a.asset_info);
          var bAsset = getAssetDisplayName(b.asset_info);
          if (aAsset !== bAsset) return aAsset.localeCompare(bAsset);
          if (a.name !== b.name) return a.name.localeCompare(b.name);
          return a.group.localeCompare(b.group);
        });

        var html = '';
        html += '<div class="card">';
        html += '<h2>Результаты сравнения правила аудита</h2>';
        html += '<p class="small">Найдено сравнений: ' + matches.length + '</p>';
        html += '<table><thead><tr>'
             + '<th>Актив</th>'
             + '<th>Правило</th>'
             + '<th>Группа</th>'
             + '<th>До</th>'
             + '<th>После</th>'
             + '<th>Изменение</th>'
             + '<th class="print-hide">Сообщение до</th>'
             + '<th class="print-hide">Сообщение после</th>'
             + '</tr></thead><tbody>';
        for (var k = 0; k < matches.length; k++) {
          var row = matches[k];
          var beforeMeta = getAuditResultMeta(row.before_result || '');
          var afterMeta = getAuditResultMeta(row.after_result || '');
          var rowClass = getAuditRowClass(row.after_result || row.before_result || '');
          html += '<tr class="' + rowClass + '">';
          html += '<td>' + escapeHtml(getAssetDisplayName(row.asset_info)) + '</td>';
          html += '<td>' + escapeHtml(row.name) + '</td>';
          html += '<td>' + escapeHtml(row.group) + '</td>';
          html += '<td class="' + beforeMeta.cls + '">' + escapeHtml(beforeMeta.label) + '</td>';
          html += '<td class="' + afterMeta.cls + '">' + escapeHtml(afterMeta.label) + '</td>';
          html += '<td>' + escapeHtml(getAuditStateLabel(row.state)) + '</td>';
          html += '<td class="print-hide">' + escapeHtml(row.before_failures || '') + '</td>';
          html += '<td class="print-hide">' + escapeHtml(row.after_failures || '') + '</td>';
          html += '</tr>';
        }
        html += '</tbody></table>';
        var matchedAssets = {};
        for (var m = 0; m < matches.length; m++) {
          matchedAssets[matches[m].asset_id] = matches[m].asset_info || {};
        }

        var matchedAssetIds = Object.keys(matchedAssets).sort(function(a, b) {
          return getAssetDisplayName(matchedAssets[a]).localeCompare(getAssetDisplayName(matchedAssets[b]));
        });

        html += '<h3 style="margin-top:20px;">Детали аудита</h3>';
        for (var ag = 0; ag < matchedAssetIds.length; ag++) {
          var assetId = matchedAssetIds[ag];
          var assetInfo = matchedAssets[assetId] || {};
          var assetName = getAssetDisplayName(assetInfo);
          var assetRows = [];
          for (var fullKey in allKeys) {
            if (!allKeys.hasOwnProperty(fullKey)) continue;
            var fullBefore = beforeMap[fullKey] || null;
            var fullAfter = afterMap[fullKey] || null;
            var fullProbe = fullAfter || fullBefore;
            if (!fullProbe || (fullProbe.asset_id || "UNKNOWN_ASSET") !== assetId) continue;

            var fullHay = ((fullProbe.name || '') + ' ' + (fullProbe.group || '') + ' ' +
                          (fullBefore ? (fullBefore.failures || '') : '') + ' ' +
                          (fullAfter ? (fullAfter.failures || '') : '')).toLowerCase();

            assetRows.push({
              name: fullProbe.name || '',
              group: fullProbe.group || '',
              before_result: fullBefore ? (fullBefore.result || '') : '',
              after_result: fullAfter ? (fullAfter.result || '') : '',
              before_failures: fullBefore ? (fullBefore.failures || '') : '',
              after_failures: fullAfter ? (fullAfter.failures || '') : '',
              state: getAuditDiffState(fullBefore, fullAfter),
              matched_query: !q || fullHay.indexOf(q) !== -1
            });
          }

          assetRows.sort(function(a, b) {
            var stateOrder = {became_failed: 0, only_after: 1, changed: 2, only_before: 3, became_passed: 4, same: 5};
            var aBefore = (a.before_result || '').toLowerCase();
            var bBefore = (b.before_result || '').toLowerCase();
            var aAfter = (a.after_result || '').toLowerCase();
            var bAfter = (b.after_result || '').toLowerCase();
            if ((stateOrder[a.state] || 9) !== (stateOrder[b.state] || 9)) return (stateOrder[a.state] || 9) - (stateOrder[b.state] || 9);
            if ((aAfter === 'passed' ? 1 : 0) !== (bAfter === 'passed' ? 1 : 0)) return (aAfter === 'passed' ? 1 : 0) - (bAfter === 'passed' ? 1 : 0);
            if ((aBefore === 'passed' ? 1 : 0) !== (bBefore === 'passed' ? 1 : 0)) return (aBefore === 'passed' ? 1 : 0) - (bBefore === 'passed' ? 1 : 0);
            if (a.group !== b.group) return a.group.localeCompare(b.group);
            return a.name.localeCompare(b.name);
          });

          html += '<div style="margin-top:16px; padding-top:12px; border-top:1px solid #1f2937;">';
          html += '<div class="asset-display">' + escapeHtml(assetName) + '</div>';
          html += '<p class="small">Полный аудит по активу. Совпадений по запросу: ' + matches.filter(function(item) { return item.asset_id === assetId; }).length + '</p>';
          html += '<table><thead><tr>'
               + '<th>Правило</th>'
               + '<th>Результат до</th>'
               + '<th>Результат после</th>'
               + '<th>Группа</th>'
               + '<th>Сообщение до</th>'
               + '<th>Сообщение после</th>'
               + '<th>Изменение</th>'
               + '</tr></thead><tbody>';
          for (var ar = 0; ar < assetRows.length; ar++) {
            var assetRow = assetRows[ar];
            var beforeMeta = getAuditResultMeta(assetRow.before_result || '');
            var afterMeta = getAuditResultMeta(assetRow.after_result || '');
            var rowClass = getAuditRowClass(assetRow.after_result || assetRow.before_result || '');
            if (assetRow.matched_query) rowClass += ' audit-row-matched';
            html += '<tr class="' + rowClass + '">';
            html += '<td>' + escapeHtml(assetRow.name) + '</td>';
            html += '<td class="' + beforeMeta.cls + '">' + escapeHtml(beforeMeta.label) + '</td>';
            html += '<td class="' + afterMeta.cls + '">' + escapeHtml(afterMeta.label) + '</td>';
            html += '<td>' + escapeHtml(assetRow.group) + '</td>';
            html += '<td>' + escapeHtml(assetRow.before_failures || '') + '</td>';
            html += '<td>' + escapeHtml(assetRow.after_failures || '') + '</td>';
            html += '<td>' + escapeHtml(getAuditStateLabel(assetRow.state)) + '</td>';
            html += '</tr>';
          }
          html += '</tbody></table>';
          html += '</div>';
        }
        html += '<p class="small" style="margin-top:8px;">Если сканер пишет фактическое значение правила в сообщении, по нему тоже можно искать.</p>';
        html += '</div>';
        container.innerHTML = html;
      };

      window.clearAuditDiffRuleFilter = function() {
        var input = document.getElementById("auditDiffRuleInput");
        var changeInput = document.getElementById("auditDiffChangeInput");
        var container = document.getElementById("auditDiffResults");
        if (input) input.value = "";
        if (changeInput) changeInput.value = "";
        if (container) container.innerHTML = "";
      };

      // Функция для показа/скрытия пароля (если в отчёте будут пароли)
      window.togglePassword = function(passwordId, btn) {
        var span = document.getElementById(passwordId);
        if (!span) return;
        
        if (span.classList.contains('hidden-password')) {
          span.classList.remove('hidden-password');
          btn.textContent = 'Скрыть';
        } else {
          span.classList.add('hidden-password');
          btn.textContent = 'Показать';
        }
      };
    </script>
  </div></body></html>"""
    )

    return "\n".join(parts)

def search_by_cve(vuln_rows: List[Dict[str, str]], audit_summary, pass_summary, cve: str):
    cve_upper = cve.strip().upper()
    matching_assets = set()
    asset_info_map = {}
    for r in vuln_rows:
        name = (r.get("Name") or "").upper()
        if cve_upper in name:
            asset_id = normalize_ip(r)
            matching_assets.add(asset_id)
            if asset_id not in asset_info_map:
                asset_info_map[asset_id] = get_asset_info(r)

    if not matching_assets:
        print(f"Уязвимость {cve} в данных не найдена.")
        return

    print(f"Найдена уязвимость {cve} на {len(matching_assets)} актив(ах):")
    for asset_id in sorted(matching_assets):
        asset_info = asset_info_map.get(asset_id, {})
        display_name = asset_info.get('display_name', asset_id)
        print(f"\n=== Актив {display_name} ===")
        
        # Детали актива
        ip = asset_info.get('ip', '')
        if ip and ip != display_name and ip not in display_name:
            print(f"  IP: {ip}")

        # Аудит для актива
        a_stats = audit_summary["per_asset"].get(asset_id)
        if a_stats:
            p = a_stats["passed"]
            t = a_stats["total"]
            print(f"  Аудит: пройдено {p}/{t} ({percent(p, t)}%)")
        else:
            print("  Аудит: данные отсутствуют")

        # Пароли для актива
        pwd_count = pass_summary["with_password"].get(asset_id, 0)
        if pwd_count:
            print(f"  Подбор паролей: найдено {pwd_count} учётных записей с паролем")
        else:
            print("  Подбор паролей: пароли не найдены")


def search_by_asset(vuln_rows, pass_rows, audit_rows, asset: str):
    needle = asset.strip().lower()
    print(f"Поиск информации по активу: {asset}")

    # Функция для проверки совпадения актива
    def asset_matches(row: Dict[str, str]) -> bool:
        asset_info = get_asset_info(row)
        search_text = (asset_info.get('display_name', '') + ' ' + 
                      asset_info.get('ip', '') + ' ' + 
                      asset_info.get('fqdn', '') + ' ' + 
                      asset_info.get('hostname', '') + ' ' +
                      asset_info.get('asset_name', '')).lower()
        return needle in search_text

    related_vulns = [r for r in vuln_rows if asset_matches(r)]
    related_pass = [r for r in pass_rows if asset_matches(r)]
    related_audit = [r for r in audit_rows if asset_matches(r)]

    # Получаем информацию об активе из первой найденной строки
    asset_info = None
    for row_list in [related_vulns, related_pass, related_audit]:
        if row_list:
            asset_info = get_asset_info(row_list[0])
            break
    
    if not asset_info:
        print(f"Актив не найден.")
        return

    display_name = asset_info.get('display_name', asset)
    print(f"\n=== Информация по активу: {display_name} ===")
    
    # Детали актива
    ip = asset_info.get('ip', '')
    if ip and ip != display_name and ip not in display_name:
        print(f"IP: {ip}")

    print("\n=== Уязвимости ===")
    if not related_vulns:
        print("  Нет данных.")
    else:
        sev_counter = Counter()
        for r in related_vulns:
            sev = (r.get("Severity") or "").lower()
            if sev:
                sev_counter[sev] += 1
        print(f"  Всего записей: {len(related_vulns)}")
        if sev_counter:
            print("  По уровням:")
            for level, count in sev_counter.most_common():
                print(f"    {level}: {count}")

    print("\n=== Подбор паролей ===")
    if not related_pass:
        print("  Нет данных.")
    else:
        compromised = 0
        for r in related_pass:
            pwd = r.get("Пароль") or r.get("Password") or ""
            if pwd.strip():
                compromised += 1
        print(f"  Всего проверенных учётных записей: {len(related_pass)}")
        print(f"  Найдено паролей: {compromised}")

    print("\n=== Аудит конфигурации ===")
    if not related_audit:
        print("  Нет данных.")
    else:
        passed = sum(1 for r in related_audit if (r.get("Result") or "").lower() == "passed")
        total = len(related_audit)
        failed = total - passed
        print(f"  Проверок всего: {total}")
        print(f"  Пройдено: {passed}")
        print(f"  Не пройдено: {failed}")
        print(f"  Соответствие: {percent(passed, total)}%")


def interactive_menu(vuln_rows, pass_rows, audit_rows):
    vuln_summary = summarize_vulns(vuln_rows)
    pass_summary = summarize_passwords(pass_rows)
    audit_summary = summarize_audit(audit_rows)

    while True:
        print("\nВыберите действие:")
        print("  1 - Сформировать общий HTML-отчёт по всем данным")
        print("  2 - Поиск по конкретной уязвимости (CVE)")
        print("  3 - Поиск по конкретному активу (IP / имя хоста)")
        print("  4 - Поиск по ПО (название пакета)")
        print("  5 - Дифф-отчёт по уязвимостям (до/после)")
        print("  6 - Выход")
        choice = input("Ваш выбор: ").strip()

        if choice == "1":
            out = input("Имя файла для отчёта (по умолчанию report.html): ").strip() or "report.html"
            html_body = build_html_report(vuln_summary, pass_summary, audit_summary)
            with open(out, "w", encoding="utf-8") as f:
                f.write(repair_generated_html_text(html_body))
            print(f"Отчёт сохранён в {out}")
        elif choice == "2":
            cve = input("Введите идентификатор уязвимости (например, CVE-2019-1234): ").strip()
            if cve:
                search_by_cve(vuln_rows, audit_summary, pass_summary, cve)
                # Параллельно сохраняем HTML-отчёт по этой уязвимости
                safe_cve = "".join(ch if ch.isalnum() else "_" for ch in cve)
                out = f"report_cve_{safe_cve}.html"
                html_body = build_cve_query_report_html(cve, vuln_rows, pass_summary, audit_summary)
                with open(out, "w", encoding="utf-8") as f:
                    f.write(repair_generated_html_text(html_body))
                print(f"HTML-отчёт по уязвимости сохранён в {out}")
        elif choice == "3":
            asset = input("Введите IP или часть имени хоста: ").strip()
            if asset:
                search_by_asset(vuln_rows, pass_rows, audit_rows, asset)
                # Параллельно сохраняем HTML-отчёт по активу
                safe_asset = "".join(ch if ch.isalnum() else "_" for ch in asset)
                out = f"report_asset_{safe_asset}.html"
                html_body = build_asset_query_report_html(asset, vuln_rows, pass_rows, audit_rows)
                with open(out, "w", encoding="utf-8") as f:
                    f.write(repair_generated_html_text(html_body))
                print(f"HTML-отчёт по активу сохранён в {out}")
        elif choice == "4":
            software = input("Введите название ПО или пакета для поиска: ").strip()
            if software:
                # Поиск по ПО в уязвимостях
                matching_vulns = []
                for r in vuln_rows:
                    packages = r.get("RelatedPackages") or ""
                    if software.lower() in packages.lower():
                        matching_vulns.append(r)
                
                if not matching_vulns:
                    print(f"ПО '{software}' не найдено в данных уязвимостей.")
                else:
                    print(f"Найдено {len(matching_vulns)} уязвимостей для ПО '{software}':")
                    assets = {}
                    for r in matching_vulns:
                        asset_id = normalize_ip(r)
                        if asset_id not in assets:
                            assets[asset_id] = get_asset_info(r)
                    
                    print(f"Затронуто активов: {len(assets)}")
                    for asset_id, asset_info in assets.items():
                        display_name = asset_info.get('display_name', asset_id)
                        asset_vulns = [r for r in matching_vulns if normalize_ip(r) == asset_id]
                        print(f"\n  Актив {display_name}: {len(asset_vulns)} уязвимостей")
                        
                        # Детали актива
                        ip = asset_info.get('ip', '')
                        if ip and ip != display_name and ip not in display_name:
                            print(f"    IP: {ip}")
                        
                        for r in asset_vulns[:3]:  # Показываем первые 3
                            print(f"    - {r.get('Name')} ({r.get('Severity')})")
                        if len(asset_vulns) > 3:
                            print(f"    ... и еще {len(asset_vulns) - 3}")
        elif choice == "5":
            print("\n=== Дифференциальный отчёт по уязвимостям ===")
            print("Для сравнения уязвимостей 'до' и 'после' нужно указать два файла или архива.")
            print("Можно использовать как CSV файлы, так и ZIP архивы с результатами сканирования.")
            
            # Файл "до"
            before_path = input("Путь к первому файлу/архиву с уязвимостями (до исправлений): ").strip()
            if not before_path or not os.path.exists(before_path):
                print("Файл не существует или путь не указан.")
                continue
            
            # Файл "после"
            after_path = input("Путь ко второму файлу/архиву с уязвимостями (после исправлений): ").strip()
            if not after_path or not os.path.exists(after_path):
                print("Файл не существует или путь не указан.")
                continue
            
            # Загружаем данные
            print(f"\nЗагрузка данных 'до' из: {before_path}")
            before_rows = load_vuln_data_from_path(before_path)
            
            print(f"\nЗагрузка данных 'после' из: {after_path}")
            after_rows = load_vuln_data_from_path(after_path)
            
            if not before_rows:
                print("Не удалось загрузить данные 'до'.")
                continue
                
            if not after_rows:
                print("Не удалось загрузить данные 'после'.")
                continue
            
            print(f"\nЗагружено данных:")
            print(f"  'До' исправлений: {len(before_rows)} уязвимостей")
            print(f"  'После' исправлений: {len(after_rows)} уязвимостей")

            audit_before_rows = []
            audit_after_rows = []
            audit_before_path = input("\nНеобязательно: путь к аудиту 'до' (Enter чтобы пропустить): ").strip()
            audit_after_path = input("Необязательно: путь к аудиту 'после' (Enter чтобы пропустить): ").strip()
            if audit_before_path and audit_after_path:
                if not os.path.exists(audit_before_path) or not os.path.exists(audit_after_path):
                    print("Один из путей к аудиту не существует, блок сравнения правил аудита будет пропущен.")
                else:
                    print(f"\nЗагрузка аудита 'до' из: {audit_before_path}")
                    audit_before_rows = load_audit_data_from_path(audit_before_path)
                    print(f"\nЗагрузка аудита 'после' из: {audit_after_path}")
                    audit_after_rows = load_audit_data_from_path(audit_after_path)
                    print(f"  Аудит 'до': {len(audit_before_rows)} проверок")
                    print(f"  Аудит 'после': {len(audit_after_rows)} проверок")
             
            out = input("\nИмя файла для дифф-отчёта (по умолчанию report_vuln_diff.html): ").strip() or "report_vuln_diff.html"
            html_body = build_vuln_diff_report_html(before_rows, after_rows, audit_before_rows, audit_after_rows)
            with open(out, "w", encoding="utf-8") as f:
                f.write(repair_generated_html_text(html_body))
            print(f"Дифф-отчёт по уязвимостям сохранён в {out}")
        elif choice == "6":
            break
        else:
            print("Неизвестный выбор, попробуйте ещё раз.")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description=repair_cli_text(
            "Генератор отчётов по результатам сканера. "
            "На вход можно передать CSV-файлы и/или директории и ZIP архивы."
        )
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help=repair_cli_text("Пути к CSV-файлам, ZIP архивам или директориям (если не указаны — берётся текущая директория)."),
    )
    parser.add_argument(
        "--html",
        dest="html",
        help=repair_cli_text("Если указан этот параметр — сразу сформировать HTML-отчёт в указанный файл и завершить работу."),
    )
    parser.add_argument(
        "--cve",
        dest="cve",
        help=repair_cli_text("Поиск по конкретной уязвимости (CVE/BDU) без входа в интерактивное меню."),
    )
    parser.add_argument(
        "--asset",
        dest="asset",
        help=repair_cli_text("Поиск по конкретному активу без входа в интерактивное меню."),
    )
    parser.add_argument(
        "--software",
        dest="software",
        help=repair_cli_text("Поиск по ПО (название пакета) без входа в интерактивное меню."),
    )
    parser.add_argument(
        "--vuln-after",
        dest="vuln_after",
        help=repair_cli_text("Путь ко второму CSV или ZIP с уязвимостями (после исправлений) для дифф-отчёта."),
    )
    parser.add_argument(
        "--audit-before",
        dest="audit_before",
        help=repair_cli_text("Путь к CSV или ZIP с аудитом конфигурации 'до' для сравнения правил в дифф-отчёте."),
    )
    parser.add_argument(
        "--audit-after",
        dest="audit_after",
        help=repair_cli_text("Путь к CSV или ZIP с аудитом конфигурации 'после' для сравнения правил в дифф-отчёте."),
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help=repair_cli_text("Запустить локальный веб-интерфейс для загрузки файлов и генерации HTML-отчета в браузере."),
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help=repair_cli_text("Принудительно использовать старый CLI-режим. Полезно, если приложение собрано в .exe."),
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help=repair_cli_text("Хост для локального веб-интерфейса (по умолчанию 127.0.0.1)."),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help=repair_cli_text("Предпочитаемый порт для локального веб-интерфейса (по умолчанию 8765)."),
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help=repair_cli_text("Не открывать браузер автоматически при запуске веб-интерфейса."),
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    raw_argv = list(argv) if argv is not None else sys.argv[1:]

    if args.web or (getattr(sys, "frozen", False) and not raw_argv and not args.cli):
        return run_web_server(host=args.host, port=args.port, open_browser=not args.no_browser)

    # Если пользователь не передал пути через аргументы, в интерактивном сценарии
    # спрашиваем их в терминале.
    if not args.paths and not (args.html or args.cve or args.asset or args.software or args.vuln_after or args.audit_before or args.audit_after):
        print("Введите пути к CSV-файлам или ZIP-архивам (vuln.csv, pass.csv, audit.csv и т.п.).")
        print("Можно указать как отдельные файлы, так и ZIP архивы с результатами сканирования.")
        print("Каждый путь — на новой строке. Пустая строка — закончить ввод.")
        manual_paths = []
        while True:
            p = input("Путь к файлу или архиву (Enter для завершения): ").strip()
            if not p:
                break
            if os.path.exists(p):
                manual_paths.append(p)
            else:
                print(f"Предупреждение: путь {p} не существует, пропускаем")
        paths = manual_paths or ["."]
    else:
        paths = args.paths or ["."]
    
    vuln_rows, pass_rows, audit_rows = load_all(paths)

    if not (vuln_rows or pass_rows or audit_rows):
        print("Не удалось загрузить ни одного поддерживаемого CSV-файла или архива.")
        return 1

    # Непосредственный режим: только HTML-отчёт
    if args.html:
        vuln_summary = summarize_vulns(vuln_rows)
        pass_summary = summarize_passwords(pass_rows)
        audit_summary = summarize_audit(audit_rows)
        html_body = build_html_report(vuln_summary, pass_summary, audit_summary)
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(repair_generated_html_text(html_body))
        print(f"Отчёт сохранён в {args.html}")
        return 0

    # Непосредственный режим: поиск по CVE
    if args.cve:
        vuln_summary = summarize_vulns(vuln_rows)
        pass_summary = summarize_passwords(pass_rows)
        audit_summary = summarize_audit(audit_rows)
        search_by_cve(vuln_rows, audit_summary, pass_summary, args.cve)

        # Дополнительно сформировать отдельный HTML-отчёт по этой уязвимости
        safe_cve = "".join(ch if ch.isalnum() else "_" for ch in args.cve)
        out_path = f"report_cve_{safe_cve}.html"
        html_body = build_cve_query_report_html(args.cve, vuln_rows, pass_summary, audit_summary)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(repair_generated_html_text(html_body))
        print(f"HTML-отчёт по уязвимости сохранён в {out_path}")
        return 0

    # Непосредственный режим: поиск по активу
    if args.asset:
        search_by_asset(vuln_rows, pass_rows, audit_rows, args.asset)

        # Дополнительно сформировать отдельный HTML-отчёт по этому активу
        safe_asset = "".join(ch if ch.isalnum() else "_" for ch in args.asset)
        out_path = f"report_asset_{safe_asset}.html"
        html_body = build_asset_query_report_html(args.asset, vuln_rows, pass_rows, audit_rows)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(repair_generated_html_text(html_body))
        print(f"HTML-отчёт по активу сохранён в {out_path}")
        return 0

    # Непосредственный режим: поиск по ПО
    if args.software:
        # Поиск по ПО в уязвимостях
        matching_vulns = []
        for r in vuln_rows:
            packages = r.get("RelatedPackages") or ""
            if args.software.lower() in packages.lower():
                matching_vulns.append(r)
        
        if not matching_vulns:
            print(f"ПО '{args.software}' не найдено в данных уязвимостей.")
        else:
            print(f"Найдено {len(matching_vulns)} уязвимостей для ПО '{args.software}':")
            assets = {}
            for r in matching_vulns:
                asset_id = normalize_ip(r)
                if asset_id not in assets:
                    assets[asset_id] = get_asset_info(r)
            
            print(f"Затронуто активов: {len(assets)}")
            for asset_id, asset_info in assets.items():
                display_name = asset_info.get('display_name', asset_id)
                asset_vulns = [r for r in matching_vulns if normalize_ip(r) == asset_id]
                print(f"\n  Актив {display_name}: {len(asset_vulns)} уязвимостей")
                
                # Детали актива
                ip = asset_info.get('ip', '')
                if ip and ip != display_name and ip not in display_name:
                    print(f"    IP: {ip}")
                
                for r in asset_vulns[:3]:  # Показываем первые 3
                    print(f"    - {r.get('Name')} ({r.get('Severity')})")
                if len(asset_vulns) > 3:
                    print(f"    ... и еще {len(asset_vulns) - 3}")
        return 0

    # Непосредственный режим: дифф-отчёт по уязвимостям
    if args.vuln_after:
        # Проверяем, что у нас есть данные "до" (основные данные)
        if not vuln_rows:
            print("Не загружены данные 'до' для сравнения.")
            return 1
            
        print(f"Загрузка данных 'после' из: {args.vuln_after}")
        after_rows = load_vuln_data_from_path(args.vuln_after)
        
        if not after_rows:
            print("Не удалось загрузить данные 'после'.")
            return 1
            
        print(f"Загружено данных:")
        print(f"  'До' исправлений: {len(vuln_rows)} уязвимостей")
        print(f"  'После' исправлений: {len(after_rows)} уязвимостей")

        audit_before_rows = []
        audit_after_rows = []
        audit_before_path = args.audit_before
        if audit_before_path:
            print(f"Загрузка аудита 'до' из: {audit_before_path}")
            audit_before_rows = load_audit_data_from_path(audit_before_path)
        elif audit_rows:
            audit_before_rows = audit_rows

        if args.audit_after:
            print(f"Загрузка аудита 'после' из: {args.audit_after}")
            audit_after_rows = load_audit_data_from_path(args.audit_after)

        if audit_before_rows and audit_after_rows:
            print(f"  Аудит 'до': {len(audit_before_rows)} проверок")
            print(f"  Аудит 'после': {len(audit_after_rows)} проверок")
        elif args.audit_before or args.audit_after:
            print("Предупреждение: для сравнения правил аудита нужны оба набора данных ('до' и 'после').")
        
        out_path = "report_vuln_diff.html"
        html_body = build_vuln_diff_report_html(vuln_rows, after_rows, audit_before_rows, audit_after_rows)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(repair_generated_html_text(html_body))
        print(f"Дифф-отчёт по уязвимостям сохранён в {out_path}")
        return 0

    # По умолчанию — интерактивное меню
    interactive_menu(vuln_rows, pass_rows, audit_rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

