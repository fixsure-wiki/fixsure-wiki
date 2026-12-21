#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_sure beta CTK — 게이머를 위한 원클릭 PC 수리 도우미 (v1.2.2, customtkinter UI)

Windows 10/11용 `customtkinter` GUI 앱. 기능·로직은 순정 tkinter 버전과 같고,
화면만 Windows 11 모던 앱 스타일(진짜 둥근 모서리, 부드러운 다크 카드)로 그린다.

준비물
  pip install --upgrade customtkinter      (없으면 실행할 때 친절하게 안내한다)
  pip install --upgrade pyinstaller        (exe 로 빌드할 때만)

버튼 6개 (Ctrl+1~6)
  1. 뱅가드(Vanguard) 오류 해결
  2. 은행·관공서 보안프로그램 한 번에 삭제
  3. 스팀(Steam) 게임 실행·로딩 오류 복구
  4. 내 PC 왜 이래? 5초 자가진단
  5. 기타 — fixsure.wiki 로 이동 / 새 오류 제보
  6. 윈도우 정밀 복구 (DISM → SFC)

켜자마자 자동 감지
  화면이 뜬 뒤 250ms 에 읽기 전용 점검(startup_quick_scan)이 백그라운드로 돈다.
  뱅가드 서비스·은행 보안프로그램 개수·스팀 멈춤만 보고, 문제가 있으면 위쪽 띠에
  한 줄로 알려 주며 해당 카드 테두리를 밝혀 준다. UI 를 막지 않고,
  개인 파일은 읽지 않으며, 외부로 아무것도 보내지 않는다(익명 통계 제외).

개인정보
  익명 통계는 { "event", "app_version", "meta"(숫자만) } 세 가지만 보낸다.
  PC 이름·사용자 이름·호스트명·IP·경로를 담는 코드가 없고, 바닥글 스위치로 끌 수 있다.

원격 패치
  https://fixsure.wiki/version.json  → 새 버전 알림 · 필수 업데이트 · 서비스 종료
  https://fixsure.wiki/rules.json    → 보안프로그램 목록·URL 등 최신 규칙
  네트워크가 없거나 주소가 죽어 있어도 내장 기본값으로 그대로 동작한다.

원격 잠금 (v1.2.1)
  version.json 에 "service_ended": true 를 올리면 테스트 종료 — 카드 6개가 모두 잠기고
  빨간 배너로 안내한다. download_url 이 있으면 다운로드·위키 링크는 계속 열린다.
  "min_version" 이 지금 버전보다 높으면 필수 업데이트 — 카드 6개가 모두 잠기고
  앰버 배너에서 새 버전을 바로 내려받을 수 있다. 잠긴 카드는 어떤 수리도 실행하지 않는다.

부팅 후 경과 (v1.2.2)
  GetTickCount64 만 쓰면 '빠른 시작(Fast Startup)'으로 종료해 다시 켠 경우에도 값이
  초기화되지 않고 계속 누적된다. 그래서 System 이벤트 로그에서 마지막 세션 시작
  (콜드 부팅·빠른 시작 복귀·절전 해제 중 가장 최근) 시각을 읽어 실제 세션 시간을
  보여 주고(session_uptime_seconds), 커널 누적(GetTickCount64)이 3일 이상인데
  세션 시간은 짧으면 빠른 시작으로 쌓인 시간이라는 안내를 함께 띄운다.
  이벤트 로그를 못 읽으면 기존처럼 GetTickCount64 값으로 안전하게 돌아간다.
"""

from __future__ import annotations

import copy
import csv
import io
import json
import os
import platform
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import webbrowser
from datetime import datetime, timezone

APP_NAME = "fix_sure beta"
APP_VERSION = "1.2.2"
VERSION_URL_DEFAULT = "https://fixsure.wiki/version.json"
RULES_URL_DEFAULT = "https://fixsure.wiki/rules.json"
WIKI_URL_DEFAULT = "https://fixsure.wiki"
REPORT_URL_DEFAULT = "https://fixsure.wiki/report"

# 원격 version.json 으로 앱을 잠글 때 쓰는 문구. 서버가 message 를 비워 두면 기본 문구를 쓴다.
SERVICE_ENDED_TITLE = "fix_sure beta 테스트 종료 안내"
SERVICE_ENDED_MESSAGE_DEFAULT = "fix_sure beta 테스트가 종료되었습니다. 그동안 이용해 주셔서 감사합니다."
FORCED_UPDATE_TITLE = "필수 업데이트 안내: v%s 이상이 필요합니다. 새 버전을 내려받아 주세요."
USER_AGENT = "fix_sure-beta/%s (+https://fixsure.wiki)" % APP_VERSION

IS_WINDOWS = sys.platform.startswith("win")
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
GB = 1024 ** 3

if IS_WINDOWS:
    import winreg  # type: ignore
    import ctypes
else:
    winreg = None
    ctypes = None

try:
    import tkinter as tk
    from tkinter import font as tkfont
    from tkinter import messagebox
    TK_AVAILABLE = True
except Exception:  # tkinter가 없는 환경(Linux 서버 등)에서도 import는 되게 한다
    tk = None
    tkfont = None
    messagebox = None
    TK_AVAILABLE = False


# ---------------------------------------------------------------------------
# 0. 기본값 (오프라인 규칙)
# ---------------------------------------------------------------------------

# bank_keywords: DisplayName 에 이 문자열이 들어 있으면 "은행·관공서 보안프로그램"으로 본다.
# 키워드를 넓게(예: "ahnlab") 잡으면 V3 백신까지 지워지므로 반드시 제품명 단위로 유지한다.
DEFAULT_SECURITY_PROGRAMS = [
    {"name": "AhnLab Safe Transaction", "keywords": ["ahnlab safe transaction", "안랩 세이프 트랜잭션"], "desc": "은행·공공기관 결제 보안"},
    {"name": "AhnLab Online Security", "keywords": ["ahnlab online security", "안랩 온라인 시큐리티"], "desc": "구형 인터넷뱅킹 보안"},
    {"name": "TouchEn nxKey", "keywords": ["touchen nxkey", "touchen", "터치엔"], "desc": "키보드 입력 보안"},
    {"name": "VeraPort", "keywords": ["veraport", "베라포트"], "desc": "공인인증서·금융 통합 설치"},
    {"name": "IPinside LWS Agent", "keywords": ["ipinside"], "desc": "은행 인터넷뱅킹"},
    {"name": "CrossEX", "keywords": ["crossex", "크로스ex"], "desc": "공공기관 전자문서"},
    {"name": "INISAFE CrossWeb EX", "keywords": ["inisafe", "이니세이프"], "desc": "금융·공공 보안"},
    {"name": "Delfino", "keywords": ["delfino", "델피노"], "desc": "기업·관공서 문서 보안"},
    {"name": "nProtect", "keywords": ["nprotect online security", "nprotect keycrypt", "nprotect netizen", "엔프로텍트"], "exclude": ["gameguard"], "desc": "키보드·화면 보안"},
    {"name": "AnySign", "keywords": ["anysign", "애니사인"], "desc": "전자서명"},
    {"name": "MagicLine", "keywords": ["magicline", "매직라인"], "desc": "금융 단말 보안"},
    {"name": "XecureWeb", "keywords": ["xecureweb", "시큐어웹"], "desc": "금융 웹 보안"},
    {"name": "WIZVERA", "keywords": ["wizvera", "위즈베라"], "desc": "인증서 이동·보안"},
    {"name": "MarkAny", "keywords": ["markany", "마크애니"], "desc": "문서 DRM·워터마크"},
    {"name": "SoftCamp", "keywords": ["softcamp", "소프트캠프"], "desc": "기업 문서 보안"},
]

DEFAULT_RULES = {
    "version": 1,
    "wiki_url": WIKI_URL_DEFAULT,
    "report_url": REPORT_URL_DEFAULT,
    "report_api_url": "",
    "telemetry_url": "",
    "security_programs": DEFAULT_SECURITY_PROGRAMS,
}

SERVICE_STATE_LABELS = {
    1: "중지됨",
    2: "시작 중",
    3: "중지 중",
    4: "실행 중",
    5: "계속 중",
    6: "일시 중지 중",
    7: "일시 중지됨",
}

STATUS_LABELS = {"good": "정상", "warn": "주의", "bad": "위험", "info": "정보"}

# 익명 통계 상태. url 은 rules.json(원격 포함)에서, enabled 는 사용자 스위치·settings.json 에서 온다.
TELEMETRY_STATE = {"url": "", "enabled": True}

# 보낼 수 있는 이벤트 이름은 여기 있는 것뿐이다. 목록에 없으면 아무것도 보내지 않는다.
# (이름에 사용자 이름·경로가 섞여 들어가는 사고를 구조적으로 막는다)
TELEMETRY_EVENTS = frozenset({
    "vanguard", "security", "steam", "diagnosis", "misc", "repair",
    "wiki", "update_download",
    "startup_detected_vanguard", "startup_detected_security",
    "startup_detected_steam", "startup_clean",
})

# meta 에 담을 수 있는 키. 값은 0 이상의 정수(불리언 포함)만 허용한다.
TELEMETRY_META_KEYS = frozenset({
    "security_count", "vanguard_issue", "steam_issue", "detected_count",
    "repair_steps", "admin",
})

SETTINGS_FILE = "settings.json"


# ---------------------------------------------------------------------------
# 1. 공통 유틸
# ---------------------------------------------------------------------------

def resource_dir():
    """실행 파일 기준 폴더. (PyInstaller onefile 은 exe 옆 폴더)"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def decode_output(data):
    if isinstance(data, str):
        return data
    if not data:
        return ""
    for encoding in ("utf-8", "cp949", "mbcs", "latin-1"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", "replace")


def run_command(args, timeout=25):
    """콘솔 창 없이 명령을 실행하고 (종료코드, 출력) 을 돌려준다."""
    if not IS_WINDOWS:
        return 127, "이 기능은 Windows에서만 동작합니다."
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        return 127, "명령을 찾을 수 없습니다: %s" % args[0]
    except subprocess.TimeoutExpired:
        return 124, "명령이 시간 안에 끝나지 않았습니다."
    except OSError as exc:
        return 1, "실행 오류: %s" % exc
    output = decode_output(proc.stdout) + decode_output(proc.stderr)
    return proc.returncode, output.strip()


def summarize_output(text, limit=120):
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""


def is_admin():
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_frozen():
    return bool(getattr(sys, "frozen", False))


def open_url(url):
    """기본 브라우저로 연다. 앱이 관리자 권한일 때 브라우저가 권한 문제로 안 열리는 경우가 있어
    Windows 에서는 explorer.exe 를 거쳐 일반 권한으로 연다."""
    if IS_WINDOWS:
        try:
            subprocess.Popen(["explorer.exe", url], creationflags=CREATE_NO_WINDOW)
            return
        except Exception:
            pass
    try:
        webbrowser.open(url, new=2)
    except Exception:
        pass


def open_path(path):
    if not path:
        return False
    if IS_WINDOWS:
        try:
            subprocess.Popen(["explorer.exe", os.path.normpath(path)])
            return True
        except Exception:
            pass
    try:
        if IS_WINDOWS:
            os.startfile(path)  # type: ignore[attr-defined]
        else:
            webbrowser.open("file://" + path)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 2. JSON · 버전 · 원격 패치
# ---------------------------------------------------------------------------

def fetch_json(url, timeout=6):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(512 * 1024)
    return json.loads(raw.decode("utf-8", "replace"))


def normalize_programs(raw):
    result = []
    if not isinstance(raw, list):
        return result
    for item in raw:
        if isinstance(item, str) and item.strip():
            name = item.strip()
            result.append({"name": name, "keywords": [name.lower()], "exclude": [], "desc": ""})
            continue
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        keywords = item.get("keywords")
        if isinstance(keywords, str):
            keywords = [keywords]
        if not isinstance(keywords, list):
            keywords = []
        keywords = [str(k).strip() for k in keywords if str(k).strip()]
        exclude = item.get("exclude")
        if isinstance(exclude, str):
            exclude = [exclude]
        if not isinstance(exclude, list):
            exclude = []
        exclude = [str(x).strip() for x in exclude if str(x).strip()]
        if not name and not keywords:
            continue
        result.append({
            "name": name or keywords[0],
            "keywords": keywords or [name.lower()],
            "exclude": exclude,
            "desc": str(item.get("desc", "")),
        })
    return result


def merge_rules(remote, base):
    """원격 rules.json 을 기본값 위에 덮어쓴다. 깨진 값은 조용히 무시."""
    rules = copy.deepcopy(base)
    if not isinstance(remote, dict):
        return rules
    programs = normalize_programs(remote.get("security_programs"))
    if programs:
        rules["security_programs"] = programs
    for key in ("wiki_url", "report_url", "report_api_url", "telemetry_url"):
        value = remote.get(key)
        if isinstance(value, str) and value.strip():
            rules[key] = value.strip()
    version = remote.get("version")
    if isinstance(version, int):
        rules["version"] = version
    return rules


def load_local_rules():
    """exe 옆(또는 소스 옆)의 rules.json 이 있으면 함께 반영한다."""
    rules = copy.deepcopy(DEFAULT_RULES)
    path = os.path.join(resource_dir(), "rules.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            local = json.load(handle)
    except (OSError, ValueError):
        return rules
    return merge_rules(local, rules)


def version_tuple(value):
    numbers = re.findall(r"\d+", str(value))
    return tuple(int(n) for n in numbers[:4])


def is_newer(remote, local):
    a = version_tuple(remote)
    b = version_tuple(local)
    if not a:
        return False
    size = max(len(a), len(b))
    a = a + (0,) * (size - len(a))
    b = b + (0,) * (size - len(b))
    return a > b


def load_settings():
    """exe 옆 settings.json 에서 사용자 선택(익명 통계 ON/OFF)만 읽는다. 없거나 깨졌으면 기본값."""
    settings = {"telemetry": True}
    path = os.path.join(resource_dir(), SETTINGS_FILE)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, ValueError):
        return settings
    if isinstance(raw, dict) and isinstance(raw.get("telemetry"), bool):
        settings["telemetry"] = raw["telemetry"]
    return settings


def save_settings(settings):
    """사용자 선택만 로컬에 저장한다. 실패해도 앱 동작에는 영향이 없다."""
    path = os.path.join(resource_dir(), SETTINGS_FILE)
    payload = {"telemetry": bool((settings or {}).get("telemetry", True))}
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
        return True
    except OSError:
        return False


def safe_event_name(event_name):
    """이벤트 이름을 [a-z0-9_] 40자로 정규화하고, 허용 목록에 없으면 빈 문자열을 돌려준다."""
    text = str(event_name or "").strip().lower()
    text = re.sub(r"[^a-z0-9_]+", "_", text).strip("_")[:40]
    return text if text in TELEMETRY_EVENTS else ""


def safe_meta(meta):
    """meta 에서 '허용된 키 + 0 이상 정수'만 남긴다.
    문자열·경로·음수는 버리고, 불리언은 0/1로 바꾼다(개수 통계라면 그것으로 충분하다)."""
    clean = {}
    for key, value in (meta or {}).items():
        name = str(key).strip().lower()
        if name not in TELEMETRY_META_KEYS:
            continue
        if isinstance(value, bool):
            clean[name] = 1 if value else 0
        elif isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            clean[name] = int(value)
    return clean


def telemetry_payload(event_name, meta=None):
    """전송 본문을 만든다. 이 함수 밖에서는 payload 를 조립하지 않는다.
    담기는 값: event(허용 목록 이름), app_version, meta(숫자만). 그 외에는 아무것도 없다."""
    event = safe_event_name(event_name)
    if not event:
        return None
    return {"event": event, "app_version": APP_VERSION, "meta": safe_meta(meta)}


def telemetry_enabled():
    return bool(TELEMETRY_STATE.get("enabled", True))


def track_event(event_name, **meta):
    """익명 기능 클릭 통계.

    보내는 것: { "event", "app_version", "meta" } — meta 는 0 이상 정수만.
    보내지 않는 것: PC 이름(hostname), 사용자 이름, IP, OS 경로, 앱 설치 경로,
                    실행 목록, 파일 이름, 이메일. 이런 값을 담는 코드는 이 파일에 없다.
    telemetry_url 이 비어 있거나 스위치가 OFF 면 네트워크를 아예 건드리지 않는다."""
    if not telemetry_enabled():
        return False
    url = (TELEMETRY_STATE.get("url") or "").strip()
    if not url.lower().startswith("http"):
        return False
    payload = telemetry_payload(event_name, meta)
    if payload is None:
        return False

    def _send():
        try:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            request = urllib.request.Request(
                url, data=body, method="POST",
                headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
            )
            with urllib.request.urlopen(request, timeout=4) as response:
                response.read(2048)
        except Exception:
            pass

    threading.Thread(target=_send, daemon=True).start()
    return True


# ---------------------------------------------------------------------------
# 3. 프로세스 · 서비스 · 레지스트리
# ---------------------------------------------------------------------------

def parse_mem_kb(text):
    digits = re.sub(r"[^\d]", "", text or "")
    return int(digits) if digits else 0


def list_processes():
    code, output = run_command(["tasklist", "/FO", "CSV", "/NH"], timeout=20)
    if code != 0:
        return []
    rows = []
    for row in csv.reader(io.StringIO(output)):
        if len(row) < 5:
            continue
        name = row[0].strip()
        pid = row[1].strip()
        if not name or not pid.isdigit():
            continue
        rows.append({"name": name, "pid": pid, "mem_kb": parse_mem_kb(row[4])})
    return rows


def process_running(image_name):
    target = image_name.lower()
    return any(p["name"].lower() == target for p in list_processes())


def top_processes(limit=5):
    grouped = {}
    for proc in list_processes():
        key = proc["name"]
        grouped[key] = grouped.get(key, 0) + proc["mem_kb"]
    ordered = sorted(grouped.items(), key=lambda item: item[1], reverse=True)
    return ordered[:limit]


def parse_service_state(output):
    """sc query 출력에서 상태 코드(1=중지, 4=실행)를 뽑는다. 한·영 Windows 모두 대응."""
    for line in (output or "").splitlines():
        if ("STATE" in line.upper()) or ("상태" in line):
            match = re.search(r":\s*(\d+)", line)
            if match:
                return int(match.group(1))
    return None


def service_state(name):
    empty = {"name": name, "exists": False, "code": None, "label": "확인 불가", "raw": ""}
    if not IS_WINDOWS:
        return empty
    code, output = run_command(["sc", "query", name], timeout=15)
    if code != 0 or not output:
        return {"name": name, "exists": False, "code": None, "label": "설치되지 않음", "raw": output}
    state_code = parse_service_state(output)
    return {
        "name": name,
        "exists": True,
        "code": state_code,
        "label": SERVICE_STATE_LABELS.get(state_code, "알 수 없음"),
        "raw": output,
    }


def _uninstall_roots():
    return [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]


def _read_reg_value(key, name):
    try:
        value, _kind = winreg.QueryValueEx(key, name)
        return "" if value is None else str(value)
    except OSError:
        return ""


def scan_installed_programs():
    """제어판 '프로그램 제거'에 등록된 항목을 32/64비트 · 사용자 레지스트리까지 훑는다."""
    if not IS_WINDOWS or winreg is None:
        return []
    entries = []
    seen = set()
    for hive, path in _uninstall_roots():
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as root:
                index = 0
                while True:
                    try:
                        sub_name = winreg.EnumKey(root, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        with winreg.OpenKey(root, sub_name) as sub:
                            display_name = _read_reg_value(sub, "DisplayName").strip()
                            if not display_name:
                                continue
                            key_id = display_name.lower()
                            if key_id in seen:
                                continue
                            seen.add(key_id)
                            entries.append({
                                "name": display_name,
                                "version": _read_reg_value(sub, "DisplayVersion").strip(),
                                "publisher": _read_reg_value(sub, "Publisher").strip(),
                                "uninstall": _read_reg_value(sub, "UninstallString").strip(),
                                "quiet": _read_reg_value(sub, "QuietUninstallString").strip(),
                                "key": "%s\\%s" % (path, sub_name),
                            })
                    except OSError:
                        continue
        except OSError:
            continue
    return entries


def match_security_programs(installed, programs):
    matched = []
    for entry in installed:
        # 제품 이름(DisplayName)만 본다. 제조사(publisher)로 넓게 잡으면 다른 프로그램까지 걸린다.
        haystack = entry.get("name", "").lower()
        for program in programs:
            keywords = program.get("keywords") or [program.get("name", "")]
            excludes = program.get("exclude") or []
            if any(str(word).lower() in haystack for word in excludes if str(word).strip()):
                continue
            if any(str(word).lower() in haystack for word in keywords if str(word).strip()):
                item = dict(entry)
                item["rule_name"] = program.get("name", "")
                item["note"] = program.get("desc", "")
                matched.append(item)
                break
    matched.sort(key=lambda item: item["name"].lower())
    return matched


def prepare_uninstall_command(entry):
    """레지스트리에 적힌 제거 명령을 실제 실행 가능한 형태로 다듬는다.
    반환: (명령 문자열, 자동 모드 여부). 명령이 없으면 ("", False)."""
    command = (entry.get("quiet") or entry.get("uninstall") or "").strip()
    if not command:
        return "", False
    command = os.path.expandvars(command)
    quiet_mode = bool(entry.get("quiet"))

    # MSI 로 설치된 프로그램이 "MsiExec.exe /I{GUID}" 로 등록된 경우가 있다.
    # /I 는 '설치/복구'라서 제거가 안 되므로 /X 로 바꿔 준다.
    lower = command.lower()
    if "msiexec" in lower and "/x" not in lower and "/uninstall" not in lower:
        product = re.search(r"\{[0-9A-Fa-f\-]{36}\}", command)
        if product:
            command = "msiexec.exe /x %s /qn /norestart" % product.group(0)
            quiet_mode = True
    return command, quiet_mode


def uninstall_program(entry, timeout=300):
    """QuietUninstallString 우선, 없으면 UninstallString. 반환: (성공여부, 메시지)"""
    if not IS_WINDOWS:
        return False, "Windows에서만 실행할 수 있습니다."
    command, quiet_mode = prepare_uninstall_command(entry)
    if not command:
        return False, "제거 명령이 없습니다. 제어판에서 직접 제거해 주세요."

    try:
        proc = subprocess.Popen(
            command,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception as exc:
        return False, "실행 실패: %s" % exc
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "응답이 없어 기다리기를 멈췄습니다. 제거 창이 떠 있으면 직접 완료해 주세요."
    if code == 0:
        return True, "완료%s" % (" (자동 모드)" if quiet_mode else "")
    return False, "종료 코드 %s" % code


# ---------------------------------------------------------------------------
# 4. 기능 1 — 뱅가드
# ---------------------------------------------------------------------------

def find_vgtray_path():
    candidates = []
    for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_name)
        if base:
            candidates.append(os.path.join(base, "Riot Vanguard", "vgtray.exe"))
    if IS_WINDOWS and winreg is not None:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run") as key:
                for value_name in ("vgc", "Riot Vanguard", "vgtray"):
                    try:
                        raw, _kind = winreg.QueryValueEx(key, value_name)
                    except OSError:
                        continue
                    text = str(raw)
                    match = re.search(r'"([^"]+\.exe)"', text) or re.search(r"([A-Za-z]:\\[^\"]+\.exe)", text)
                    if match and os.path.basename(match.group(1)).lower() == "vgtray.exe":
                        candidates.append(match.group(1))
        except OSError:
            pass
    for path in candidates:
        if path and os.path.basename(path).lower() == "vgtray.exe" and os.path.exists(path):
            return path
    return ""


def check_vanguard():
    items = []
    admin = is_admin()
    items.append({
        "label": "관리자 권한",
        "value": "확인됨" if admin else "일반 권한",
        "status": "good" if admin else "warn",
        "hint": "" if admin else "서비스를 다시 시작하려면 앱을 관리자 권한으로 실행해야 합니다. 창 위쪽 '관리자 권한 필요'를 눌러 주세요.",
    })

    vgc = service_state("vgc")
    if not vgc["exists"]:
        items.append({
            "label": "vgc 서비스",
            "value": "설치되지 않음",
            "status": "bad",
            "hint": "뱅가드가 설치되지 않았거나 설치가 손상됐습니다. VALORANT 또는 Riot Client 를 실행하면 자동으로 설치됩니다.",
        })
    elif vgc["code"] == 4:
        items.append({"label": "vgc 서비스", "value": "실행 중", "status": "good", "hint": ""})
    else:
        items.append({
            "label": "vgc 서비스",
            "value": vgc["label"],
            "status": "bad",
            "hint": "뱅가드 서비스가 멈춰 있습니다. 아래 '뱅가드 서비스 재시작'을 눌러 주세요. (게임이 켜져 있으면 함께 종료됩니다)",
        })

    vgk = service_state("vgk")
    if vgk["exists"] and vgk["code"] == 4:
        items.append({"label": "vgk 드라이버", "value": "실행 중", "status": "good", "hint": ""})
    elif vgk["exists"]:
        items.append({
            "label": "vgk 드라이버",
            "value": vgk["label"],
            "status": "bad",
            "hint": "커널 드라이버는 강제로 지우면 부팅이 꼬일 수 있습니다. PC를 재부팅하면 대부분 해결됩니다.",
        })
    else:
        items.append({
            "label": "vgk 드라이버",
            "value": "설치되지 않음",
            "status": "bad",
            "hint": "VALORANT 를 실행하면 뱅가드가 자동으로 설치합니다. 설치가 반복 실패하면 PC를 재부팅한 뒤 다시 실행해 보세요.",
        })

    processes = list_processes()
    tray_names = [p["name"] for p in processes if p["name"].lower() == "vgtray.exe"]
    if tray_names:
        items.append({"label": "vgtray.exe", "value": "실행 중", "status": "good", "hint": ""})
    else:
        items.append({
            "label": "vgtray.exe",
            "value": "실행 중 아님",
            "status": "warn",
            "hint": "트레이 프로그램이 꺼져 있습니다. 'vgtray 재시작'을 누르거나 VALORANT 를 실행하면 다시 켜집니다.",
        })

    game_names = ("valorant.exe", "league of legends.exe", "leagueclientux.exe")
    game_running = any(p["name"].lower() in game_names for p in processes)
    return {"items": items, "game_running": game_running, "admin": admin}


def restart_service_and_report(name, stop_timeout=45, start_timeout=45):
    lines = []
    code, output = run_command(["net", "stop", name, "/y"], timeout=stop_timeout)
    lines.append(("%s 중지" % name, code == 0, summarize_output(output) or "중지 요청 완료"))
    time.sleep(1.2)
    code, output = run_command(["net", "start", name], timeout=start_timeout)
    lines.append(("%s 시작" % name, code == 0, summarize_output(output) or "시작 요청 완료"))
    time.sleep(1.0)
    state = service_state(name)
    lines.append(("%s 최종 상태" % name, state["code"] == 4, state["label"]))
    return lines


def restart_vgtray():
    lines = []
    code, output = run_command(["taskkill", "/IM", "vgtray.exe", "/F"], timeout=20)
    stopped = code == 0
    lines.append(("vgtray 종료", True, summarize_output(output) or ("종료함" if stopped else "실행 중이 아니었음")))
    path = find_vgtray_path()
    if path and os.path.exists(path):
        try:
            subprocess.Popen(
                [path],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            time.sleep(1.5)
            running = process_running("vgtray.exe")
            lines.append(("vgtray 시작", running, "실행 중" if running else "확인되지 않음 — VALORANT 실행 시 자동 시작"))
        except Exception as exc:
            lines.append(("vgtray 시작", False, "실행 실패: %s" % exc))
    else:
        lines.append(("vgtray 시작", False, "경로를 찾지 못했습니다. VALORANT 를 실행하면 자동으로 시작됩니다."))
    return lines


# ---------------------------------------------------------------------------
# 5. 기능 3 — 스팀
# ---------------------------------------------------------------------------

STEAM_KILLABLE = ("steam.exe", "steamwebhelper.exe", "gameoverlayui.exe")
STEAM_PROCESSES = STEAM_KILLABLE + ("steamservice.exe",)


def find_steam_path():
    if IS_WINDOWS and winreg is not None:
        candidates = [
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Valve\Steam"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam"),
        ]
        for hive, path in candidates:
            try:
                with winreg.OpenKey(hive, path) as key:
                    for value_name in ("SteamPath", "InstallPath"):
                        try:
                            value = str(winreg.QueryValueEx(key, value_name)[0])
                        except OSError:
                            continue
                        if value and os.path.isdir(value):
                            return os.path.normpath(value)
            except OSError:
                continue
    for env_name in ("ProgramFiles(x86)", "ProgramFiles"):
        base = os.environ.get(env_name)
        if base:
            candidate = os.path.join(base, "Steam")
            if os.path.isdir(candidate):
                return candidate
    return ""


def dir_stats(path, file_limit=20000):
    if not path or not os.path.isdir(path):
        return 0, 0
    total = 0
    count = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
                count += 1
            except OSError:
                continue
            if count >= file_limit:
                return total, count
    return total, count


def check_steam():
    items = []
    processes = list_processes()
    running = [proc["name"] for proc in processes if proc["name"].lower() in STEAM_PROCESSES]
    if running:
        items.append({
            "label": "스팀 프로세스",
            "value": "%d개 실행 중" % len(running),
            "status": "warn",
            "hint": "스팀이 켜져 있습니다. 게임이 실행되지 않거나 로딩에서 멈출 때는 '스팀 완전 종료'로 한 번 정리해 주세요.",
        })
    else:
        items.append({"label": "스팀 프로세스", "value": "실행 중 아님", "status": "good", "hint": ""})

    service = service_state("steamservice")
    if service["exists"]:
        if service["code"] == 4:
            items.append({"label": "Steam 서비스", "value": "실행 중", "status": "good", "hint": ""})
        else:
            items.append({
                "label": "Steam 서비스",
                "value": service["label"],
                "status": "warn",
                "hint": "Steam Client Service 가 멈춰 있습니다. 'Steam 서비스 재시작'을 눌러 주세요.",
            })
    else:
        items.append({
            "label": "Steam 서비스",
            "value": "설치되지 않음",
            "status": "warn",
            "hint": "스팀이 설치되어 있지 않거나 서비스가 등록되지 않았습니다. 스팀을 관리자 권한으로 한 번 실행해 보세요.",
        })

    steam_path = find_steam_path()
    downloading = os.path.join(steam_path, "steamapps", "downloading") if steam_path else ""
    appcache = os.path.join(steam_path, "appcache") if steam_path else ""
    if steam_path and os.path.isdir(downloading):
        size, count = dir_stats(downloading)
        status = "warn" if size > 2 * GB else "good"
        hint = "다운로드가 멈춘 흔적이 남아 있습니다. 스팀 설정 → 다운로드에서 캐시를 지우고 다시 받아 보세요." if status == "warn" else ""
        items.append({
            "label": "다운로드 캐시",
            "value": "%s · 파일 %d개" % (format_bytes(size), count),
            "status": status,
            "hint": hint,
        })
    else:
        items.append({
            "label": "다운로드 캐시",
            "value": "폴더 없음",
            "status": "info",
            "hint": "스팀 설치 경로를 찾지 못했거나 다운로드 기록이 없습니다.",
        })

    if steam_path and os.path.isdir(appcache):
        size, count = dir_stats(appcache)
        items.append({
            "label": "appcache",
            "value": "%s · 파일 %d개" % (format_bytes(size), count),
            "status": "info",
            "hint": "스팀 UI·상점 캐시입니다. 상점이 하얗게 뜨거나 로딩이 느릴 때 정리하면 좋습니다.",
        })
    else:
        items.append({"label": "appcache", "value": "폴더 없음", "status": "info", "hint": ""})

    if steam_path:
        items.append({"label": "설치 경로", "value": steam_path, "status": "info", "hint": ""})
    return {"items": items, "steam_path": steam_path, "downloading": downloading, "appcache": appcache}


def kill_steam_processes():
    lines = []
    for name in STEAM_KILLABLE:
        code, output = run_command(["taskkill", "/IM", name, "/F"], timeout=20)
        ok = code in (0, 128)  # 128 = 이미 실행 중이 아님
        lines.append(("%s 종료" % name, ok,
                      summarize_output(output) or ("종료함" if code == 0 else "실행 중이 아니었음")))
    time.sleep(1.0)
    remaining = [p["name"] for p in list_processes() if p["name"].lower() in STEAM_KILLABLE]
    lines.append(("남은 스팀 프로세스", not remaining, ", ".join(remaining) if remaining else "없음"))
    return lines


# ---------------------------------------------------------------------------
# 6. 기능 4 — 자가진단
# ---------------------------------------------------------------------------

def _filetime_value(filetime):
    return (filetime.dwHighDateTime << 32) + filetime.dwLowDateTime


def cpu_percent(sample_seconds=0.45):
    if not IS_WINDOWS or ctypes is None:
        return None

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

    try:
        kernel32 = ctypes.windll.kernel32
        idle1, kernel1, user1 = FILETIME(), FILETIME(), FILETIME()
        if not kernel32.GetSystemTimes(ctypes.byref(idle1), ctypes.byref(kernel1), ctypes.byref(user1)):
            return None
        idle_a, kernel_a, user_a = _filetime_value(idle1), _filetime_value(kernel1), _filetime_value(user1)
        time.sleep(sample_seconds)
        idle2, kernel2, user2 = FILETIME(), FILETIME(), FILETIME()
        if not kernel32.GetSystemTimes(ctypes.byref(idle2), ctypes.byref(kernel2), ctypes.byref(user2)):
            return None
        idle_b, kernel_b, user_b = _filetime_value(idle2), _filetime_value(kernel2), _filetime_value(user2)
        idle_delta = idle_b - idle_a
        total_delta = (kernel_b - kernel_a) + (user_b - user_a)
        if total_delta <= 0:
            return None
        usage = (total_delta - idle_delta) / float(total_delta) * 100.0
        return max(0.0, min(100.0, usage))
    except Exception:
        return None


def memory_info():
    if not IS_WINDOWS or ctypes is None:
        return None

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_uint32),
            ("dwMemoryLoad", ctypes.c_uint32),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("ullAvailExtendedVirtual", ctypes.c_uint64),
        ]

    try:
        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return None
        return {
            "total": int(status.ullTotalPhys),
            "avail": int(status.ullAvailPhys),
            "percent": float(status.dwMemoryLoad),
        }
    except Exception:
        return None


def uptime_seconds():
    if IS_WINDOWS and ctypes is not None:
        try:
            get_tick = ctypes.windll.kernel32.GetTickCount64
            get_tick.restype = ctypes.c_ulonglong
            return get_tick() / 1000.0
        except Exception:
            pass
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as handle:
            return float(handle.read().split()[0])
    except Exception:
        return None


# 마지막 세션 시작(콜드 부팅·빠른 시작 복귀·절전 해제)을 알려 주는 System 로그 이벤트.
# 빠른 시작으로 켜면 Kernel-General 12 대신 Kernel-Boot 27(BootType 1)과
# Power-Troubleshooter 1 이 남기 때문에 네 가지를 모두 본다.
SESSION_START_QUERY = (
    "*[System["
    "(Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12)"
    " or (Provider[@Name='Microsoft-Windows-Kernel-Boot'] and EventID=27)"
    " or (Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1)"
    " or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=107)"
    "]]"
)
SESSION_EVENT_TIMEOUT = 3


def parse_event_log_time(xml_text):
    """wevtutil XML 의 <TimeCreated SystemTime='...Z'/> 를 epoch 초로 바꾼다. 없으면 None."""
    # 출력이 UTF-16 으로 디코딩돼 글자 사이에 NUL 이 끼어도 찾을 수 있게 지운다.
    text = (xml_text or "").replace("\x00", "")
    match = re.search(
        r"<TimeCreated[^>]*\bSystemTime=[\"']"
        r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z?[\"']",
        text,
    )
    if not match:
        return None
    fraction = ((match.group(7) or "") + "000000")[:6]
    try:
        moment = datetime(
            int(match.group(1)), int(match.group(2)), int(match.group(3)),
            int(match.group(4)), int(match.group(5)), int(match.group(6)),
            int(fraction), tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    return moment.timestamp()


def session_uptime_seconds(timeout=SESSION_EVENT_TIMEOUT):
    """마지막으로 전원을 켠(콜드 부팅·빠른 시작 복귀·절전 해제 중 가장 최근) 뒤 지난 시간(초).

    Windows System 이벤트 로그에서 가장 최근 세션 시작 이벤트의 시각을 읽는다.
    run_command 가 CREATE_NO_WINDOW 로 실행하고 timeout 초 안에 끝나지 않으면 멈춘다.
    wevtutil 이 없거나 실패·타임아웃·이벤트 없음이면 None 을 돌려줘
    uptime_seconds()(GetTickCount64)로 안전하게 폴백하게 한다."""
    if not IS_WINDOWS:
        return None
    code, output = run_command(
        ["wevtutil", "qe", "System", "/q:" + SESSION_START_QUERY, "/c:1", "/rd:true", "/f:xml"],
        timeout=timeout,
    )
    if code != 0:
        return None
    started = parse_event_log_time(output)
    if started is None:
        return None
    return max(0.0, time.time() - started)


def disk_usage(path=None):
    target = path or ("C:\\" if IS_WINDOWS else "/")
    try:
        usage = shutil.disk_usage(target)
    except OSError:
        return None
    return {"target": target, "total": usage.total, "used": usage.used, "free": usage.free}


def ping_latency(host="8.8.8.8"):
    if IS_WINDOWS:
        code, output = run_command(["ping", "-n", "1", "-w", "1500", host], timeout=8)
    else:
        code, output = run_command(["ping", "-c", "1", "-W", "2", host], timeout=8)
    if not output:
        return None
    match = re.search(r"(?:time|시간)[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", output, re.IGNORECASE)
    if not match:
        return None
    try:
        return float(match.group(1).replace(",", "."))
    except ValueError:
        return None


def dns_latency(host="www.google.com", timeout=3.0):
    """주소 변환 시간(ms). 응답이 늦으면 timeout 초 뒤 포기해서 자가진단이 멈추지 않게 한다."""
    result = {}

    def _lookup():
        start = time.perf_counter()
        try:
            socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            result["ms"] = (time.perf_counter() - start) * 1000.0
        except OSError as exc:
            result["err"] = str(exc)

    worker = threading.Thread(target=_lookup, daemon=True)
    worker.start()
    worker.join(timeout)
    if "ms" in result:
        return result["ms"], ""
    if "err" in result:
        return None, result["err"]
    return None, "응답 없음(시간 초과)"


def format_bytes(value):
    try:
        amount = float(value)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if amount < 1024 or unit == "TB":
            if unit in ("B", "KB"):
                return "%d%s" % (int(amount), unit)
            return "%.1f%s" % (amount, unit)
        amount /= 1024.0
    return "-"


def format_uptime(seconds):
    if seconds is None:
        return "확인 불가"
    total = int(seconds)
    if total < 60:
        return "1분 미만"
    days, remainder = divmod(total, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    if days:
        return "%d일 %d시간" % (days, hours)
    if hours:
        return "%d시간 %d분" % (hours, minutes)
    return "%d분" % minutes


def os_description():
    if IS_WINDOWS:
        release = platform.release()
        version = platform.version()
        parts = version.split(".")
        build = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        name = "Windows 11" if build >= 22000 else "Windows %s" % release
        machine = platform.machine()
        arch = "64비트" if machine.endswith("64") or machine.lower().startswith("arm") else machine
        return "%s %s (%s)" % (name, version, arch)
    return "%s %s" % (platform.system(), platform.release())


def run_diagnosis():
    items = []
    items.append({"label": "운영체제", "value": os_description(), "status": "info", "hint": ""})

    cpu = cpu_percent()
    if cpu is None:
        items.append({
            "label": "CPU 사용률", "value": "측정 불가", "status": "info",
            "hint": "Windows에서만 측정됩니다." if not IS_WINDOWS else "잠시 뒤 다시 진단해 주세요.",
        })
    else:
        status = "good" if cpu < 60 else ("warn" if cpu < 85 else "bad")
        hint = "" if status == "good" else "백그라운드 프로그램이 CPU를 많이 쓰고 있습니다. 잠시 기다렸다가 다시 진단해 보세요."
        items.append({"label": "CPU 사용률", "value": "%d%%" % round(cpu), "status": status, "hint": hint})

    memory = memory_info()
    if memory and memory["total"]:
        used = memory["total"] - memory["avail"]
        percent = memory["percent"]
        status = "good" if percent < 75 else ("warn" if percent < 90 else "bad")
        if status == "bad":
            hint = "메모리가 거의 찼습니다. 브라우저 탭과 게임 런처를 정리하고, 그래도 부족하면 재부팅하세요."
        elif status == "warn":
            hint = "메모리 사용량이 높습니다. 아래 '메모리 점유 상위'를 보고 많이 쓰는 프로그램을 정리해 보세요."
        else:
            hint = ""
        items.append({
            "label": "메모리",
            "value": "%s / %s 사용 (%d%%)" % (format_bytes(used), format_bytes(memory["total"]), round(percent)),
            "status": status, "hint": hint,
        })
    else:
        items.append({"label": "메모리", "value": "측정 불가", "status": "info", "hint": ""})

    disk = disk_usage()
    if disk and disk["total"]:
        free = disk["free"]
        percent_free = free / float(disk["total"]) * 100.0
        if percent_free < 5 or free < 3 * GB:
            status = "bad"
            hint = "여유 공간이 너무 적습니다. 게임 업데이트와 임시 파일 저장이 실패할 수 있어요. 5GB 이상 비워 주세요."
        elif percent_free < 15 or free < 10 * GB:
            status = "warn"
            hint = "여유 공간이 넉넉하지 않습니다. 다운로드 폴더와 임시 파일을 정리해 두세요."
        else:
            status = "good"
            hint = ""
        items.append({
            "label": "C: 드라이브",
            "value": "%s 여유 / %s (%d%% 남음)" % (format_bytes(free), format_bytes(disk["total"]), round(percent_free)),
            "status": status, "hint": hint,
        })
    else:
        items.append({"label": "C: 드라이브", "value": "확인 불가", "status": "info", "hint": ""})

    kernel_sec = uptime_seconds()
    session_sec = session_uptime_seconds()
    if session_sec is not None and kernel_sec is not None and session_sec > kernel_sec:
        # GetTickCount64(커널 누적) 보다 세션 시간이 길 수는 없다 — 이상치면 커널 시간으로 맞춘다.
        session_sec = kernel_sec
    seconds = session_sec if session_sec is not None else kernel_sec
    if seconds is None:
        items.append({"label": "부팅 후 경과", "value": "확인 불가", "status": "info", "hint": ""})
    else:
        if seconds >= 7 * 86400:
            status = "bad"
            hint = "일주일 넘게 연속으로 켜져 있습니다. 재부팅만 해도 메모리·드라이버 문제가 크게 줄어듭니다."
        elif seconds >= 3 * 86400:
            status = "warn"
            hint = "3일 넘게 연속으로 켜 두었습니다. 게임이 갑자기 느려지면 '다시 시작'을 먼저 해 보세요."
        elif kernel_sec is not None and kernel_sec >= 3 * 86400 and kernel_sec - seconds >= 3600:
            # 실제 세션은 짧은데 커널 누적만 길다 = 빠른 시작(Fast Startup)으로 쌓인 시간
            status = "warn"
            hint = ("오늘 전원 켠 시간은 짧지만, '빠른 시작'으로 종료해 커널 누적은 %s째예요. "
                    "렉이 느껴지면 '다시 시작'을 눌러 주세요." % format_uptime(kernel_sec))
        else:
            status = "good"
            hint = ""
        items.append({"label": "부팅 후 경과", "value": format_uptime(seconds), "status": status, "hint": hint})

    dns_ms, dns_error = dns_latency()
    ping = ping_latency()
    if ping is None:
        if dns_ms is not None:
            status = "warn"
            hint = "ping(ICMP)이 막힌 네트워크입니다. DNS는 정상이라 인터넷은 연결되어 있습니다. 게임 핑은 게임 안에서 확인하세요."
        else:
            status = "bad"
            hint = "인터넷이 끊겼거나 방화벽이 막고 있습니다. 공유기와 랜선/와이파이를 확인하세요."
        items.append({"label": "인터넷 지연", "value": "응답 없음", "status": status, "hint": hint})
    else:
        status = "good" if ping < 50 else ("warn" if ping < 150 else "bad")
        hint = "" if status == "good" else "핑이 높습니다. 와이파이 대신 랜선을 쓰거나 공유기 위치를 옮겨 보세요."
        items.append({"label": "인터넷 지연", "value": "%dms" % round(ping), "status": status, "hint": hint})

    if dns_ms is None:
        items.append({
            "label": "DNS 응답", "value": "실패", "status": "bad",
            "hint": "주소를 찾지 못했습니다. DNS를 1.1.1.1 또는 8.8.8.8 로 바꿔 보세요.%s" % (" (%s)" % dns_error if dns_error else ""),
        })
    else:
        status = "good" if dns_ms < 100 else ("warn" if dns_ms < 300 else "bad")
        hint = "" if status == "good" else "주소 변환이 느립니다. DNS 서버를 1.1.1.1 로 바꾸면 빨라질 수 있습니다."
        items.append({"label": "DNS 응답", "value": "%dms" % round(dns_ms), "status": status, "hint": hint})

    tops = top_processes(5)
    if tops:
        summary = ", ".join("%s %s" % (name, format_bytes(kb * 1024)) for name, kb in tops)
        items.append({
            "label": "메모리 점유 상위", "value": summary, "status": "info",
            "hint": "게임 중 끊김이 있다면 여기 1~2위 프로그램을 끄고 다시 해 보세요.",
        })
    else:
        items.append({"label": "메모리 점유 상위", "value": "확인 불가", "status": "info", "hint": ""})

    return items


def build_diagnosis_summary(items):
    lines = ["[fix_sure beta 자가진단 %s]" % now_text()]
    for item in items:
        lines.append("- %s: %s [%s]" % (item["label"], item["value"], STATUS_LABELS.get(item["status"], item["status"])))
    bad = sum(1 for item in items if item["status"] == "bad")
    warn = sum(1 for item in items if item["status"] == "warn")
    if bad:
        verdict = "위험 %d건 — 조치가 필요합니다." % bad
    elif warn:
        verdict = "주의 %d건 — 가볍게 정리해 보세요." % warn
    else:
        verdict = "큰 문제 없음. 쾌적한 상태입니다."
    lines.append("종합: %s" % verdict)
    return "\n".join(lines), verdict, bad, warn



# ---------------------------------------------------------------------------
# 6-9. 윈도우 정밀 복구 — DISM + SFC
#      (기존 0~6절 함수는 그대로 두고, 이 기능만 이 절에 더한다)
# ---------------------------------------------------------------------------

REPAIR_STEPS = (
    ("DISM 이미지 복구", "Dism.exe", ["/Online", "/Cleanup-image", "/Restorehealth"],
     "윈도우 구성 요소 저장소를 검사하고, 손상된 이미지를 마이크로소프트 서버에서 받아 복구합니다."),
    ("SFC 시스템 파일 검사", "sfc.exe", ["/scannow"],
     "보호된 시스템 파일을 검사하고, 문제가 있으면 정상 파일로 교체합니다."),
)

REPAIR_TIMEOUT = 2400          # 40분 — DISM 이 느린 PC 에서도 끝날 수 있는 안전한 상한
REPAIR_PERCENT_STEP = 4.0      # 진행률이 이만큼(%) 움직일 때마다 화면 숫자를 갱심


def system32_tool(name):
    """%SystemRoot%\\System32 안의 도구 경로. 없으면 이름만 돌려주고 PATH 에 맡긴다."""
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    path = os.path.join(root, "System32", name)
    try:
        if os.path.exists(path):
            return path
    except Exception:
        pass
    return name


def extract_percent(text):
    """'[===== 28.9%]' 같은 줄에서 진행률만 뽑는다. 없으면 None."""
    match = re.search(r"(\d{1,3}(?:[.,]\d)?)\s*%", text or "")
    if not match:
        return None
    try:
        return max(0.0, min(100.0, float(match.group(1).replace(",", "."))))
    except ValueError:
        return None


def stream_command_lines(args, on_line, timeout=REPAIR_TIMEOUT):
    """명령 출력을 1바이트씩 읽어 \\r · \\n 을 모두 줄바꿈으로 보고 실시간으로 전달한다.

    DISM 은 진행률을 캐리지리턴(\\r)으로만 다시 그려서 readline() 으로는 한참 동안
    아무 것도 안 나온 것처럼 보인다. 그래서 읽기 전용 스레드가 한 글자씩 읽어 큐에 넣고,
    이 함수(이미 백그라운드 스레드)는 큐에서 꺼내 전달한다. 출력이 뚝 끊겨도
    timeout 안에 스스로 끝낼 수 있다. 반환: (종료 코드, 성공 여부)
    """
    if not IS_WINDOWS:
        on_line("이 기능은 Windows 10/11 전용입니다.")
        return 127, False
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        on_line("명령을 찾을 수 없습니다: %s" % args[0])
        return 127, False
    except Exception as exc:  # 권한·정책 차단 등
        on_line("실행하지 못했습니다: %s" % exc)
        return 1, False

    outlet = queue.Queue()
    state = {"done": False}

    def reader():
        buffer = b""
        try:
            while True:
                chunk = proc.stdout.read(1)
                if not chunk:
                    break
                if chunk in (b"\n", b"\r"):
                    text = decode_output(buffer).strip()
                    buffer = b""
                    if text:
                        outlet.put(text)
                else:
                    buffer += chunk
                    if len(buffer) >= 2000:      # 줄바꿈이 아주 긴 줄 방어
                        outlet.put(decode_output(buffer)[:300])
                        buffer = b""
        except Exception as exc:
            outlet.put("출력 읽기 오류: %s" % exc)
        finally:
            if buffer:
                text = decode_output(buffer).strip()
                if text:
                    outlet.put(text)
            try:
                proc.stdout.close()
            except Exception:
                pass
            state["done"] = True
            outlet.put(None)

    threading.Thread(target=reader, daemon=True).start()

    started = time.time()
    timed_out = False
    while True:
        try:
            text = outlet.get(timeout=0.4)
        except queue.Empty:
            if state["done"]:
                break
            if time.time() - started > timeout:
                timed_out = True
                try:
                    proc.kill()
                except Exception:
                    pass
                on_line("시간이 너무 오래 걸려 중단했습니다.")
                break
            continue
        if text is None:
            break
        on_line(text)

    if timed_out:
        return 124, False
    try:
        code = proc.wait()
    except Exception:
        code = 1
    return code, code == 0


def run_system_repair(on_line, on_step=None):
    """DISM → SFC 순서로 실행하고 단계별 결과를 돌려준다."""
    results = []
    for label, tool, arguments, hint in REPAIR_STEPS:
        if callable(on_step):
            on_step(label)
        on_line("▶ %s 시작" % label)
        code, ok = stream_command_lines([system32_tool(tool)] + list(arguments), on_line)
        results.append({"label": label, "hint": hint, "code": code, "ok": bool(ok)})
        if ok:
            on_line("완료! %s — 정상적으로 끝났습니다." % label)
        else:
            on_line("실패 — %s (종료 코드 %s)" % (label, code))
    return results


# ---------------------------------------------------------------------------
# 6-10. 켜자마자 자동 감지 — 읽기 전용 빠른 점검
#       하는 일: 프로세스 목록 1회 + 제거 목록 레지스트리 1회 + vgc 서비스 상태 1회.
#       안 하는 일: 개인 파일 열기, 드라이브 전체 검사, 외부 전송(익명 통계 제외).
# ---------------------------------------------------------------------------

STARTUP_SECURITY_ALERT = 3      # 이 개수 이상 설치되어 있으면 '정리 추천'
RIOT_HINTS = ("riot vanguard", "valorant", "league of legends", "리그 오브 레전드")


def startup_quick_scan(rules=None):
    """뱅가드·보안프로그램·스팀만 가볍게 살펴본다. 결과는 화면과 익명 카운트에만 쓴다."""
    result = {
        "supported": bool(IS_WINDOWS),
        "vanguard": False, "vanguard_detail": "",
        "security_count": 0, "security_found": False,
        "steam": False,
        "recommend": "", "event": "startup_clean", "tone": "good", "severity": "none",
        "title": "", "note": "",
    }
    if not IS_WINDOWS:
        result["title"] = "PC 상태 자동 감지는 Windows 10/11 전용입니다"
        result["note"] = "지금 운영체제에서는 점검할 서비스·레지스트리가 없습니다."
        return result

    # 1) 프로세스 목록 — 스팀 점검에만 쓴다. (한 번만 부른다)
    names = set()
    try:
        names = set(p["name"].lower() for p in list_processes())
    except Exception:
        names = set()

    # 2) 제거 목록 레지스트리 — 보안프로그램 개수와 '라이엇 게임 설치 여부'에 함께 쓴다. (한 번만)
    installed = []
    try:
        installed = scan_installed_programs()
    except Exception:
        installed = []
    try:
        programs = (rules or {}).get("security_programs") or DEFAULT_SECURITY_PROGRAMS
        found = match_security_programs(installed, programs)
    except Exception:
        found = []
    result["security_count"] = len(found)
    result["security_found"] = bool(found)
    riot_installed = any(
        any(hint in str(entry.get("name", "")).lower() for hint in RIOT_HINTS)
        for entry in installed
    )

    # 3) 뱅가드 — 서비스가 멈춰 있거나, 라이엇 게임은 설치돼 있는데 vgc 서비스가 없으면 문제.
    try:
        vgc = service_state("vgc")
    except Exception:
        vgc = {"exists": False, "code": None, "label": "확인 불가"}
    if vgc.get("exists") and vgc.get("code") != 4:
        result["vanguard"] = True
        result["vanguard_detail"] = "서비스 상태: %s" % vgc.get("label", "알 수 없음")
    elif (not vgc.get("exists")) and riot_installed:
        result["vanguard"] = True
        result["vanguard_detail"] = "라이엇 게임은 설치되어 있는데 vgc 서비스가 없습니다"

    # 4) 스팀 — steam.exe 는 켜져 있는데 화면 도우미(steamwebhelper)가 없으면 멈춘 상태로 본다.
    result["steam"] = ("steam.exe" in names) and ("steamwebhelper.exe" not in names)

    # 5) 한 줄 감지 문구 + 추천 카드 (우선순위: 뱅가드 > 보안프로그램 > 스팀)
    if result["vanguard"]:
        result.update({
            "recommend": "vanguard", "event": "startup_detected_vanguard",
            "tone": "accent", "severity": "bad",
            "title": "감지됨: 뱅가드(vgc) 서비스가 멈춰 있어요" if vgc.get("exists")
                     else "감지됨: 뱅가드가 설치돼 있는데 vgc 서비스가 없어요",
            "note": "1번 카드를 누르면 서비스·드라이버·트레이를 한 번에 점검합니다. "
                    "%s · 게임이 켜져 있으면 잠시 꺼 두세요." % (result["vanguard_detail"] or "발로란트 실행 오류"),
        })
    elif result["security_count"] >= STARTUP_SECURITY_ALERT:
        count = result["security_count"]
        result.update({
            "recommend": "security", "event": "startup_detected_security",
            "tone": "warn", "severity": "warn",
            "title": "감지됨: 은행·관공서 보안프로그램 %d개가 설치되어 있어요" % count,
            "note": "게임 렉·충돌의 흔한 원인입니다. 2번 카드에서 설치된 것만 골라 정리할 수 있어요.",
        })
    elif result["steam"]:
        result.update({
            "recommend": "steam", "event": "startup_detected_steam",
            "tone": "warn", "severity": "warn",
            "title": "감지됨: 스팀이 켜져 있는데 화면 도우미가 없어요 — 멈춘 상태일 수 있어요",
            "note": "3번 카드에서 스팀을 한 번 정리하고 다시 실행해 보세요. (게임 진행은 저장 후에)",
        })
    else:
        result.update({
            "recommend": "", "event": "startup_clean", "tone": "good", "severity": "none",
            "title": "자동 감지: 지금은 크게 걸리는 게 없어요",
            "note": "보안프로그램 %d개 · 뱅가드·스팀 문제 없음. 게임이 이상하면 4번 카드(5초 자가진단)로 확인해 보세요."
                    % result["security_count"],
        })
    return result


# ---------------------------------------------------------------------------
# 7. UI — customtkinter 모던 테마
# ---------------------------------------------------------------------------

try:
    import customtkinter as ctk  # type: ignore
    CTK_AVAILABLE = True
    CTK_IMPORT_ERROR = ""
except Exception as _ctk_error:  # 미설치 · 손상된 설치 모두 여기로
    ctk = None
    CTK_AVAILABLE = False
    CTK_IMPORT_ERROR = "%s: %s" % (_ctk_error.__class__.__name__, _ctk_error)

if CTK_AVAILABLE:
    ctk.set_appearance_mode("dark")
    try:
        ctk.set_default_color_theme("dark-blue")
    except Exception:
        pass

# 디스코드 · Windows 11 감성의 딥 슬레이트 다크 테마 (순정 버전과 같은 색)
COLORS = {
    "bg": "#0B0F17",
    "bg_deep": "#070B11",
    "panel": "#131B26",
    "card": "#131B26",
    "card_hover": "#1A2433",
    "border": "#1E293B",
    "border_hi": "#2C3E56",
    "text": "#E8EEF8",
    "muted": "#8797AD",
    "dim": "#60708A",
    "accent": "#22D3EE",
    "accent_hover": "#67E8F9",
    "accent_ink": "#04141A",
    "good": "#34D399",
    "warn": "#FBBF24",
    "bad": "#F87171",
    "info": "#60A5FA",
    "violet": "#A78BFA",
    "log_bg": "#080C13",
}

STATUS_COLORS = {
    "good": COLORS["good"],
    "warn": COLORS["warn"],
    "bad": COLORS["bad"],
    "info": COLORS["info"],
}

CARD_STATE_STYLE = {
    "idle": ("준비", "dim"),
    "running": ("진행 중", "accent"),
    "done": ("완료", "good"),
    "locked": ("잠김", "warn"),
}

PILL_TONES = {
    "dim": COLORS["dim"],
    "accent": COLORS["accent"],
    "good": COLORS["good"],
    "warn": COLORS["warn"],
    "bad": COLORS["bad"],
    "info": COLORS["info"],
    "violet": COLORS["violet"],
    "idle": COLORS["dim"],
    "running": COLORS["accent"],
    "done": COLORS["good"],
}

BUTTON_PALETTE = {}


def _rgb(value):
    text = str(value).lstrip("#")
    if len(text) == 3:
        text = "".join(ch * 2 for ch in text)
    if len(text) != 6:
        raise ValueError("bad color: %s" % value)
    return tuple(int(text[index:index + 2], 16) for index in (0, 2, 4))


def mix_hex(color_a, color_b, weight=0.5):
    """두 색을 weight 비중(color_a 쪽)으로 섞는다. 뱃지 배경 톤을 만들 때 쓴다."""
    try:
        first = _rgb(color_a)
        second = _rgb(color_b)
        ratio = max(0.0, min(1.0, float(weight)))
        return "#%02X%02X%02X" % tuple(
            int(round(first[index] * ratio + second[index] * (1.0 - ratio))) for index in range(3)
        )
    except Exception:
        return color_a


def tone_fill(tone, base=None, amount=0.18):
    return mix_hex(PILL_TONES.get(tone, tone), base or COLORS["card"], amount)


BUTTON_PALETTE.update({
    "primary": {"fill": COLORS["accent"], "hover": COLORS["accent_hover"],
                "ink": COLORS["accent_ink"], "border": COLORS["accent"], "width": 0},
    "ghost": {"fill": COLORS["panel"], "hover": COLORS["card_hover"],
              "ink": COLORS["text"], "border": COLORS["border_hi"], "width": 1},
    "soft": {"fill": tone_fill("accent", COLORS["bg"], 0.16),
             "hover": tone_fill("accent", COLORS["bg"], 0.28),
             "ink": COLORS["accent"], "border": tone_fill("accent", COLORS["bg"], 0.45),
             "width": 1},
    "danger": {"fill": COLORS["bad"], "hover": "#FCA5A5",
               "ink": "#2A0A0C", "border": COLORS["bad"], "width": 0},
})


def install_guide_text():
    return (
        "이 앱은 customtkinter 패키지로 화면을 그립니다. 아직 설치되어 있지 않습니다.\n\n"
        "1) 명령 프롬프트(또는 PowerShell)를 열고 아래를 그대로 붙여넣으세요.\n"
        "     pip install --upgrade customtkinter\n\n"
        "2) 설치가 끝나면 이 파일을 다시 실행하세요.\n"
        "     python fix_sure_beta_ctk.py\n\n"
        "· 관리자 권한은 필요 없습니다.\n"
        "· exe 로 만들 때는 build.bat 이 customtkinter 를 자동으로 설치합니다.\n"
        "· 회사 PC 처럼 설치가 막힌 곳이라면 fix_sure_beta_tk 버전을 쓰세요. 기능은 똑같습니다."
    )


def guide_missing_customtkinter():
    """customtkinter 가 없을 때: 안내 출력 + (가능하면) 자동 설치 제안."""
    guide = install_guide_text()
    print("[fix_sure beta ctk] customtkinter 가 없습니다.")
    if CTK_IMPORT_ERROR:
        print("  (원인: %s)" % CTK_IMPORT_ERROR)
    print(guide)
    if not TK_AVAILABLE:
        return 1
    try:
        answer = messagebox.askyesno(
            "customtkinter 설치 안내",
            guide + "\n\n지금 자동으로 설치할까요?\n(설치에는 인터넷 연결이 필요합니다)",
        )
    except Exception:
        return 1
    if not answer:
        return 1
    if is_frozen():
        try:
            messagebox.showwarning(
                "직접 설치 필요",
                "exe 로 실행 중이라 자동 설치를 할 수 없습니다.\n"
                "python 이 설치된 PC 에서 build.bat 으로 다시 빌드해 주세요.",
            )
        except Exception:
            pass
        return 1
    print("\n[fix_sure beta ctk] pip install --upgrade customtkinter 실행 중…\n")
    try:
        code = subprocess.call([sys.executable, "-m", "pip", "install", "--upgrade", "customtkinter"])
    except Exception as exc:
        code = 1
        print("설치 명령을 실행하지 못했습니다: %s" % exc)
    if code != 0:
        try:
            messagebox.showerror(
                "설치 실패",
                "자동 설치가 끝나지 않았습니다. 명령 프롬프트에서 직접 실행해 주세요.\n\n"
                "pip install --upgrade customtkinter\n\n"
                "계속 안 되면 fix_sure_beta_tk 버전을 사용하세요.",
            )
        except Exception:
            pass
        return 1
    try:
        messagebox.showinfo("설치 완료", "customtkinter 를 설치했습니다. 앱을 다시 실행합니다.")
    except Exception:
        pass
    try:
        subprocess.Popen([sys.executable] + sys.argv)
    except Exception:
        pass
    return 0


if TK_AVAILABLE:
    _CTkBase = ctk.CTk if CTK_AVAILABLE else object
else:
    _CTkBase = object


def button_width(text, minimum=88):
    """CTkButton 은 글자에 맞춰 늘어나지 않으므로 대략 폭을 계산해 준다."""
    width = 0
    for character in str(text):
        width += 9 if ord(character) < 0x2000 else 13
    return max(minimum, width + 34)



# ---------------------------------------------------------------------------
# 7-2. 앱 — 창 구성과 기능 흐름
# ---------------------------------------------------------------------------

class FixSureApp(_CTkBase):
    def __init__(self, rules=None):
        super().__init__(fg_color=COLORS["bg"])
        self.title("%s %s" % (APP_NAME, APP_VERSION))
        self.geometry("1080x780")
        self.minsize(980, 700)

        self.rules = rules or load_local_rules()
        self.rules_source = "내장 기본값"
        self.busy = False
        self.diagnosis_items = []
        self.diagnosis_summary = ""
        self.update_info = None
        self.cards = {}
        self.card_badges = {}
        self.card_highlights = {}
        self.card_states = {"vanguard": "idle", "security": "idle", "steam": "idle",
                            "diagnosis": "idle", "misc": "idle", "repair": "idle"}
        # 원격 잠금 상태 (v1.2.1) — 켜지면 카드 6개가 모두 수리를 실행하지 않는다.
        self.app_locked = False
        self.lock_title = ""
        self.lock_message = ""
        self.lock_tone = "warn"
        self.lock_download = False
        self.banner_mode = "optional"
        self.detection = None
        self._startup_scanned = False
        self._pending_startup_event = None
        self._repair_percent = -100.0
        self._repair_last_line = ""
        self._queue = queue.Queue()
        self._font_cache = {}

        TELEMETRY_STATE["url"] = self.rules.get("telemetry_url", "")
        TELEMETRY_STATE["enabled"] = bool(load_settings().get("telemetry", True))

        self._build_fonts()
        self._build_ui()
        self._bind_shortcuts()
        self.after(80, self._drain_queue)
        self.after(250, self._start_startup_scan)
        self.after(350, self._start_remote_refresh)

    # -- 기반 ---------------------------------------------------------------

    def _build_fonts(self):
        families = set()
        try:
            families = set(tkfont.families(self))
        except Exception:
            families = set()
        chosen = "TkDefaultFont"
        for candidate in ("Malgun Gothic", "맑은 고딕", "Apple SD Gothic Neo",
                          "Noto Sans CJK KR", "Noto Sans KR", "DejaVu Sans"):
            if candidate in families:
                chosen = candidate
                break
        self.font_family = chosen
        self.mono_family = "Consolas" if "Consolas" in families else chosen

    def font(self, size, bold=False, mono=False):
        key = (int(size), bool(bold), bool(mono))
        cached = self._font_cache.get(key)
        if cached is None:
            family = self.mono_family if mono else self.font_family
            cached = ctk.CTkFont(family=family, size=int(size),
                                 weight="bold" if bold else "normal")
            self._font_cache[key] = cached
        return cached

    def post(self, func, *args):
        self._queue.put((func, args))

    def _drain_queue(self):
        while True:
            try:
                func, args = self._queue.get_nowait()
            except queue.Empty:
                break
            try:
                func(*args)
            except Exception:
                traceback.print_exc()
        self.after(80, self._drain_queue)

    def _set_global_state(self, text, tone):
        try:
            width = 58 if len(text) <= 2 else (100 if len(text) >= 6 else 84)
            self.global_state.configure(text=text, width=width,
                                        fg_color=tone_fill(tone, COLORS["bg"], 0.18),
                                        text_color=PILL_TONES.get(tone, COLORS["text"]))
        except Exception:
            pass

    def _set_busy(self, value, text=""):
        self.busy = value
        try:
            self.status_label.configure(text=text or ("작업 중…" if value else "대기 중"),
                                        text_color=COLORS["warn"] if value else COLORS["muted"])
        except Exception:
            pass
        if value:
            try:
                self.progress.start()
            except Exception:
                pass
            self._set_global_state("작업 중", "running")
        else:
            try:
                self.progress.stop()
            except Exception:
                pass
            self._set_global_state("대기 중", "idle")

    def wiki_url(self):
        return self.rules.get("wiki_url") or WIKI_URL_DEFAULT

    def report_url(self):
        return self.rules.get("report_url") or REPORT_URL_DEFAULT

    def _log(self, message, level="info"):
        if not hasattr(self, "log_text"):
            return
        stamp = datetime.now().strftime("%H:%M:%S")
        try:
            self.log_text.configure(state="normal")
            self.log_text.insert("end", "%s  " % stamp, "stamp")
            self.log_text.insert("end", "%s\n" % message, level)
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        except Exception:
            pass

    def _bind_shortcuts(self):
        for index, key in enumerate(("vanguard", "security", "steam", "diagnosis", "misc", "repair"), start=1):
            self.bind("<Control-Key-%d>" % index, lambda _e, k=key: self.on_card(k))
        self.bind("<F5>", lambda _e: self.on_card("diagnosis"))

    # -- 레이아웃 -----------------------------------------------------------

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(5, weight=1)

        self._build_header()
        self._build_banner()
        self._build_detect()
        self._build_toolbar()
        self._build_cards()
        self._build_log()
        self._build_footer()

        self._log("fix_sure beta CTK v%s 준비 완료. 증상을 골라 주세요." % APP_VERSION, "muted")

    def _build_header(self):
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(18, 4))
        header.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(header, text="FS", width=42, height=42, corner_radius=13,
                     fg_color=tone_fill("accent", COLORS["bg"], 0.22),
                     text_color=COLORS["accent"], font=self.font(15, bold=True)
                     ).grid(row=0, column=0, padx=(0, 12))

        titles = ctk.CTkFrame(header, fg_color="transparent")
        titles.grid(row=0, column=1, sticky="w")
        line = ctk.CTkFrame(titles, fg_color="transparent")
        line.pack(anchor="w")
        ctk.CTkLabel(line, text="fix_sure", font=self.font(23, bold=True),
                     text_color=COLORS["text"]).pack(side="left")
        ctk.CTkLabel(line, text="BETA", width=54, height=22, corner_radius=8,
                     fg_color=tone_fill("accent", COLORS["bg"], 0.20),
                     text_color=COLORS["accent"], font=self.font(10, bold=True)
                     ).pack(side="left", padx=(8, 0), pady=(5, 0))
        ctk.CTkLabel(titles, text="게이머를 위한 원클릭 PC 수리", font=self.font(12),
                     text_color=COLORS["muted"], anchor="w").pack(anchor="w")

        right = ctk.CTkFrame(header, fg_color="transparent")
        right.grid(row=0, column=2, sticky="e")

        admin = is_admin()
        self.admin_badge = ctk.CTkLabel(
            right, text="관리자 권한" if admin else "관리자 권한 필요",
            width=78 if admin else 108, height=24, corner_radius=12,
            fg_color=tone_fill("done" if admin else "warn", COLORS["bg"], 0.18),
            text_color=COLORS["good"] if admin else COLORS["warn"],
            font=self.font(11, bold=True), cursor="hand2")
        self.admin_badge.pack(side="left", padx=(0, 8))
        self.admin_badge.bind("<Button-1>", lambda _e: self.relaunch_as_admin())

        ctk.CTkLabel(right, text="v%s" % APP_VERSION, width=62, height=24, corner_radius=10,
                     fg_color=mix_hex(COLORS["text"], COLORS["bg"], 0.07),
                     text_color=COLORS["muted"], font=self.font(11)
                     ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(right, text="fixsure.wiki ↗", command=self.open_wiki, width=124, height=28,
                      corner_radius=9, fg_color="transparent", hover_color=COLORS["card"],
                      text_color=COLORS["info"], font=self.font(11, bold=True)
                      ).pack(side="left")

    def _build_banner(self):
        self.banner_fill = tone_fill("accent", COLORS["bg"], 0.12)
        self.banner = ctk.CTkFrame(self, corner_radius=14, fg_color=self.banner_fill,
                                   border_width=1, border_color=tone_fill("accent", COLORS["bg"], 0.38))
        self.banner.grid(row=1, column=0, sticky="ew", padx=24, pady=(8, 0))
        self.banner.grid_columnconfigure(0, weight=1)

        text_box = ctk.CTkFrame(self.banner, fg_color="transparent")
        text_box.grid(row=0, column=0, sticky="w", padx=16, pady=10)
        self.banner_title = ctk.CTkLabel(text_box, text="", font=self.font(13, bold=True),
                                         text_color=COLORS["text"], anchor="w")
        self.banner_title.pack(anchor="w")
        self.banner_note = ctk.CTkLabel(text_box, text="", font=self.font(12),
                                        text_color=COLORS["muted"], anchor="w", justify="left",
                                        wraplength=620)
        self.banner_note.pack(anchor="w")

        buttons = ctk.CTkFrame(self.banner, fg_color="transparent")
        buttons.grid(row=0, column=1, sticky="e", padx=14, pady=10)
        self.banner_download = self._button(buttons, "다운로드", self.open_download,
                                            kind="primary", height=30)
        self.banner_download.pack(side="left", padx=(0, 6))
        self.banner_later = self._button(buttons, "나중에", self.hide_banner, kind="ghost", height=30)
        self.banner_later.pack(side="left")

        self.banner.grid_remove()

    def _build_detect(self):
        """켜자마자 자동 감지 결과를 보여 주는 얇은 띠. 문제가 있을 때만 나타난다."""
        self.detect_frame = ctk.CTkFrame(
            self, corner_radius=12, fg_color=tone_fill("accent", COLORS["bg"], 0.10),
            border_width=1, border_color=tone_fill("accent", COLORS["bg"], 0.45))
        self.detect_frame.grid(row=2, column=0, sticky="ew", padx=24, pady=(8, 0))
        self.detect_frame.grid_columnconfigure(1, weight=1)

        self.detect_dot = ctk.CTkLabel(self.detect_frame, text="●", width=18,
                                       font=self.font(12, bold=True), text_color=COLORS["accent"])
        self.detect_dot.grid(row=0, column=0, padx=(14, 4), pady=10)

        text_box = ctk.CTkFrame(self.detect_frame, fg_color="transparent")
        text_box.grid(row=0, column=1, sticky="w", pady=8)
        self.detect_title = ctk.CTkLabel(text_box, text="", font=self.font(13, bold=True),
                                         text_color=COLORS["text"], anchor="w", justify="left",
                                         wraplength=620)
        self.detect_title.pack(anchor="w")
        self.detect_note = ctk.CTkLabel(text_box, text="", font=self.font(11), text_color=COLORS["muted"],
                                        anchor="w", justify="left", wraplength=620)
        self.detect_note.pack(anchor="w")

        side = ctk.CTkFrame(self.detect_frame, fg_color="transparent")
        side.grid(row=0, column=2, sticky="e", padx=(8, 12), pady=8)
        self.detect_action = self._button(side, "카드 보기", self.open_recommended_card,
                                          kind="soft", height=28)
        self.detect_action.pack(side="left", padx=(0, 6))
        ctk.CTkButton(side, text="×", width=28, height=28, corner_radius=9,
                      fg_color="transparent", hover_color=COLORS["card_hover"],
                      text_color=COLORS["dim"], font=self.font(13, bold=True),
                      command=self.hide_detection).pack(side="left")

        self.detect_frame.grid_remove()

    def _build_toolbar(self):
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.grid(row=3, column=0, sticky="ew", padx=24, pady=(16, 0))
        row.grid_columnconfigure(1, weight=1)

        left = ctk.CTkFrame(row, fg_color="transparent")
        left.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(left, text="원클릭 수리", font=self.font(16, bold=True),
                     text_color=COLORS["text"]).pack(side="left")
        ctk.CTkLabel(left, text="증상을 고르면 점검하고, 필요한 것만 고칩니다.", font=self.font(12),
                     text_color=COLORS["muted"]).pack(side="left", padx=(10, 0), pady=(3, 0))

        right = ctk.CTkFrame(row, fg_color="transparent")
        right.grid(row=0, column=1, sticky="e")
        self.global_state = ctk.CTkLabel(right, text="대기 중", width=58, height=24, corner_radius=12,
                                         fg_color=tone_fill("idle", COLORS["bg"], 0.18),
                                         text_color=COLORS["dim"], font=self.font(11, bold=True))
        self.global_state.pack(side="left", padx=(0, 10))
        self.progress = ctk.CTkProgressBar(right, width=132, height=6, corner_radius=3,
                                           mode="indeterminate",
                                           progress_color=COLORS["accent"],
                                           fg_color=COLORS["border"])
        self.progress.pack(side="left")

    def _wire_card(self, card, widgets, command):
        def enter(_event=None):
            try:
                card.configure(fg_color=COLORS["card_hover"])
            except Exception:
                pass

        def leave(event=None):
            if event is not None:
                try:
                    under = card.winfo_containing(event.x_root, event.y_root)
                except Exception:
                    under = None
                if under is not None and str(under).startswith(str(card)):
                    return
            try:
                card.configure(fg_color=COLORS["card"])
            except Exception:
                pass

        def click(_event=None):
            command()

        for widget in widgets:
            try:
                widget.bind("<Enter>", enter)
                widget.bind("<Leave>", leave)
                widget.bind("<Button-1>", click)
            except Exception:
                continue

    def _make_card(self, parent, key, code, tone, title, desc):
        card = ctk.CTkFrame(parent, corner_radius=16, fg_color=COLORS["card"],
                            border_width=1, border_color=COLORS["border"], cursor="hand2")
        card.grid_columnconfigure(1, weight=1)

        badge = ctk.CTkLabel(card, text=code, width=46, height=46, corner_radius=14,
                             fg_color=tone_fill(tone, COLORS["card"], 0.20),
                             text_color=PILL_TONES.get(tone, tone),
                             font=self.font(14, bold=True))
        badge.grid(row=0, column=0, rowspan=2, padx=(16, 14), pady=16)

        title_label = ctk.CTkLabel(card, text=title, font=self.font(15, bold=True),
                                   text_color=COLORS["text"], anchor="w", justify="left")
        title_label.grid(row=0, column=1, sticky="sw", pady=(18, 0))

        desc_label = ctk.CTkLabel(card, text=desc, font=self.font(12), text_color=COLORS["muted"],
                                  anchor="w", justify="left", wraplength=330)
        desc_label.grid(row=1, column=1, sticky="nw", pady=(3, 18))

        right = ctk.CTkFrame(card, fg_color="transparent")
        right.grid(row=0, column=2, rowspan=2, sticky="e", padx=(12, 16))

        status = ctk.CTkLabel(right, text="준비", width=58, height=22, corner_radius=11,
                              fg_color=tone_fill("idle", COLORS["card"], 0.18),
                              text_color=COLORS["dim"], font=self.font(11, bold=True))
        status.pack()
        arrow = ctk.CTkLabel(right, text="›", font=self.font(18), text_color=COLORS["dim"])
        arrow.pack()

        widgets = [card, badge, title_label, desc_label, right, status, arrow]
        self._wire_card(card, widgets, lambda k=key: self.on_card(k))

        def reflow(event=None):
            try:
                desc_label.configure(wraplength=max(200, int(event.width) - 220))
            except Exception:
                pass

        try:
            card.bind("<Configure>", reflow)
        except Exception:
            pass

        self.cards[key] = card
        self.card_badges[key] = status
        return card

    def _build_cards(self):
        grid = ctk.CTkFrame(self, fg_color="transparent")
        grid.grid(row=4, column=0, sticky="ew", padx=24, pady=(10, 0))
        grid.grid_columnconfigure(0, weight=1, uniform="cards")
        grid.grid_columnconfigure(1, weight=1, uniform="cards")

        cards = [
            ("vanguard", "VG", "bad", "뱅가드(Vanguard) 오류 해결",
             "발로란트가 안 켜지거나 'Vanguard 오류'가 뜰 때 — 서비스·드라이버·트레이를 한 번에 점검"),
            ("security", "DEL", "warn", "은행·관공서 보안프로그램 한 번에 삭제",
             "게임 렉·충돌의 주범 — 설치된 보안프로그램만 골라서 정리"),
            ("steam", "ST", "accent", "스팀 게임 실행·로딩 오류 복구",
             "게임이 안 켜지거나 다운로드가 멈출 때 — 프로세스·캐시·서비스 점검"),
            ("diagnosis", "5S", "good", "내 PC 왜 이래? 5초 자가진단",
             "CPU·메모리·디스크·부팅 시간·네트워크를 5초 만에 한국어로 진단"),
            ("misc", "↗", "violet", "기타 — 위키에서 더 찾기 / 새 오류 제보",
             "fixsure.wiki 해결법 보기, 겪은 오류를 보내 주면 다음 버전에 반영"),
            ("repair", "FIX", "info", "윈도우 정밀 복구 (DISM + SFC)",
             "게임이 계속 튕기거나 블루스크린이 반복될 때 — 윈도우 시스템 파일을 검사하고 복구 (5~20분)"),
        ]
        # 2열 × 3행 — 카드 6개가 정확히 반으로 나뉘어 좌우 균형이 맞는다.
        # 기존 Ctrl+1~5 는 그대로 두고, 정밀 복구를 Ctrl+6 으로 붙였다.
        for index, (key, code, tone, title, desc) in enumerate(cards):
            card = self._make_card(grid, key, code, tone, title, desc)
            row, column = divmod(index, 2)
            card.grid(row=row, column=column, sticky="nsew",
                      padx=(0 if column == 0 else 8, 0), pady=(0, 8))

    def _build_log(self):
        panel = ctk.CTkFrame(self, corner_radius=16, fg_color=COLORS["panel"],
                             border_width=1, border_color=COLORS["border"])
        panel.grid(row=5, column=0, sticky="nsew", padx=24, pady=(6, 8))
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_rowconfigure(1, weight=1)

        head = ctk.CTkFrame(panel, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 6))
        head.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(head, text="작업 로그", font=self.font(12, bold=True),
                     text_color=COLORS["text"], anchor="w").grid(row=0, column=0, sticky="w")
        self.status_label = ctk.CTkLabel(head, text="대기 중", font=self.font(11),
                                         text_color=COLORS["muted"], anchor="e")
        self.status_label.grid(row=0, column=1, sticky="e", padx=(0, 10))
        clear = ctk.CTkButton(head, text="지우기", width=60, height=24, corner_radius=8,
                              fg_color="transparent", hover_color=COLORS["card_hover"],
                              text_color=COLORS["dim"], font=self.font(11),
                              command=self._clear_log)
        clear.grid(row=0, column=2, sticky="e")

        self.log_text = ctk.CTkTextbox(panel, corner_radius=10, fg_color=COLORS["log_bg"],
                                       border_width=1, border_color=COLORS["border"],
                                       text_color="#C9D4E3", font=self.font(12, mono=True),
                                       wrap="word", height=150)
        self.log_text.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 14))
        for level, color in (("stamp", COLORS["dim"]), ("muted", COLORS["muted"]),
                             ("info", COLORS["text"]), ("good", COLORS["good"]),
                             ("warn", COLORS["warn"]), ("bad", COLORS["bad"])):
            try:
                self.log_text.tag_config(level, foreground=color)
            except Exception:
                continue
        self.log_text.configure(state="disabled")

    def _build_footer(self):
        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.grid(row=6, column=0, sticky="ew", padx=24, pady=(0, 14))
        footer.grid_columnconfigure(1, weight=1)
        self.rules_label = ctk.CTkLabel(footer, text="규칙: 불러오는 중…", font=self.font(11),
                                        text_color=COLORS["muted"], anchor="w")
        self.rules_label.grid(row=0, column=0, sticky="w")

        # 개인정보 안내 — 누르면 무엇을 보내고 무엇을 보내지 않는지 자세히 보여 준다.
        self.privacy_label = ctk.CTkLabel(
            footer, text="Ctrl+1~6 · 개인정보 수집 없음 · 익명 기능 클릭 통계만 전송",
            font=self.font(11), text_color=COLORS["dim"], anchor="e", cursor="hand2")
        self.privacy_label.grid(row=0, column=1, sticky="e", padx=(12, 14))
        self.privacy_label.bind("<Button-1>", lambda _e: self.show_privacy())

        self.telemetry_switch = ctk.CTkSwitch(
            footer, text="", width=44, switch_width=34, switch_height=16, corner_radius=8,
            border_width=0, progress_color=COLORS["accent"], fg_color=COLORS["border_hi"],
            button_color=COLORS["text"], button_hover_color=COLORS["accent_hover"],
            text_color=COLORS["muted"], font=self.font(11),
            onvalue=True, offvalue=False, command=self.on_toggle_telemetry)
        self.telemetry_switch.grid(row=0, column=2, sticky="e")
        try:
            if telemetry_enabled():
                self.telemetry_switch.select()
            else:
                self.telemetry_switch.deselect()
        except Exception:
            pass

        self.telemetry_label = ctk.CTkLabel(
            footer, text="익명 통계 ON" if telemetry_enabled() else "익명 통계 OFF",
            font=self.font(11, bold=True),
            text_color=COLORS["muted"] if telemetry_enabled() else COLORS["warn"],
            anchor="e", cursor="hand2")
        self.telemetry_label.grid(row=0, column=3, sticky="e", padx=(4, 0))
        self.telemetry_label.bind("<Button-1>", lambda _e: self.toggle_telemetry())

    def _clear_log(self):
        try:
            self.log_text.configure(state="normal")
            self.log_text.delete("1.0", "end")
            self.log_text.configure(state="disabled")
        except Exception:
            pass

    def _button(self, master, text, command, kind="primary", height=34, width=None):
        palette = BUTTON_PALETTE.get(kind, BUTTON_PALETTE["primary"])
        return ctk.CTkButton(
            master, text=text, command=command, height=height,
            width=width if width is not None else button_width(text),
            corner_radius=10, font=self.font(12, bold=True),
            fg_color=palette["fill"], hover_color=palette["hover"],
            text_color=palette["ink"], border_width=palette["width"],
            border_color=palette["border"],
        )

    # -- 모달 ---------------------------------------------------------------

    def _modal(self, title, width=720, height=640, subtitle=""):
        window = ctk.CTkToplevel(self)
        window.title("%s — %s" % (title, APP_NAME))
        try:
            window.configure(fg_color=COLORS["bg"])
        except Exception:
            pass
        try:
            window.transient(self)
        except Exception:
            pass
        window.geometry("%dx%d" % (width, height))
        try:
            window.minsize(min(width, 580), 420)
        except Exception:
            pass
        try:
            window.after(150, window.lift)
        except Exception:
            pass
        window.bind("<Escape>", lambda _e: window.destroy())

        header = ctk.CTkFrame(window, fg_color="transparent")
        header.pack(fill="x", padx=24, pady=(20, 0))
        ctk.CTkLabel(header, text="FIX_SURE BETA", font=self.font(10, bold=True),
                     text_color=COLORS["accent"], anchor="w").pack(anchor="w")
        ctk.CTkLabel(header, text=title, font=self.font(19, bold=True),
                     text_color=COLORS["text"], anchor="w", justify="left"
                     ).pack(anchor="w", pady=(2, 0))
        if subtitle:
            ctk.CTkLabel(header, text=subtitle, font=self.font(12), text_color=COLORS["muted"],
                         anchor="w", justify="left", wraplength=width - 50
                         ).pack(anchor="w", pady=(4, 0))

        divider = ctk.CTkFrame(window, height=1, corner_radius=0, fg_color=COLORS["border"])
        divider.pack(fill="x", padx=24, pady=(12, 0))
        return window

    def _result_row(self, master, item, wrap):
        color = STATUS_COLORS.get(item.get("status", "info"), COLORS["info"])
        available = max(220, wrap - 130)
        row = ctk.CTkFrame(master, corner_radius=10, fg_color=COLORS["panel"],
                           border_width=1, border_color=COLORS["border"])
        row.pack(fill="x", pady=(0, 6))
        row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(row, text="●", font=self.font(11), text_color=color
                     ).grid(row=0, column=0, sticky="n", padx=(12, 6), pady=(10, 0))
        ctk.CTkLabel(row, text=item.get("label", ""), font=self.font(12, bold=True),
                     text_color=COLORS["text"], anchor="w", justify="left"
                     ).grid(row=0, column=1, columnspan=2, sticky="w", pady=(10, 0))
        value = ctk.CTkLabel(row, text=item.get("value", ""), font=self.font(12),
                             text_color=color, anchor="w", justify="left", wraplength=available)
        value.grid(row=1, column=1, columnspan=2, sticky="w", pady=(2, 0))

        hint = item.get("hint") or ""
        if hint:
            ctk.CTkLabel(row, text=hint, font=self.font(11), text_color=COLORS["muted"],
                         anchor="w", justify="left", wraplength=available
                         ).grid(row=2, column=1, columnspan=2, sticky="w", pady=(4, 10))
        else:
            row.grid_columnconfigure(1, weight=1)
            value.grid_configure(pady=(2, 10))
        return row

    def show_results(self, title, items, actions=(), note="", note_color=None,
                     subtitle="", width=720, height=640):
        window = self._modal(title, width=width, height=height, subtitle=subtitle)

        bar = ctk.CTkFrame(window, fg_color="transparent")
        bar.pack(side="bottom", fill="x", padx=24, pady=(10, 18))
        self._button(bar, "닫기", window.destroy, kind="ghost").pack(side="right")
        for label, callback in actions:
            self._button(bar, label, callback, kind="primary").pack(side="left", padx=(0, 8))

        body = ctk.CTkFrame(window, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=24, pady=(10, 0))

        if note:
            color = note_color or COLORS["muted"]
            note_frame = ctk.CTkFrame(body, corner_radius=10,
                                      fg_color=tone_fill(color, COLORS["bg"], 0.14),
                                      border_width=1,
                                      border_color=tone_fill(color, COLORS["bg"], 0.40))
            note_frame.pack(fill="x", pady=(0, 10))
            ctk.CTkLabel(note_frame, text=note, font=self.font(12, bold=True), text_color=color,
                         anchor="w", justify="left", wraplength=width - 90
                         ).pack(fill="x", padx=12, pady=10)

        scroller = ctk.CTkScrollableFrame(body, fg_color="transparent")
        scroller.pack(fill="both", expand=True)
        for item in items:
            self._result_row(scroller, item, width)

        try:
            window.focus_set()
            window.after(160, window.lift)
        except Exception:
            pass
        return window

    def show_text_window(self, title, text, subtitle="", width=700, height=540):
        window = self._modal(title, width=width, height=height, subtitle=subtitle)

        bar = ctk.CTkFrame(window, fg_color="transparent")
        bar.pack(side="bottom", fill="x", padx=24, pady=(10, 18))
        self._button(bar, "닫기", window.destroy, kind="ghost").pack(side="right")
        self._button(bar, "복사", lambda: self.copy_text(text, window), kind="soft").pack(side="left")

        box = ctk.CTkTextbox(window, corner_radius=12, fg_color=COLORS["log_bg"],
                             border_width=1, border_color=COLORS["border"],
                             text_color="#D6DEEC", font=self.font(12), wrap="word")
        box.pack(fill="both", expand=True, padx=24, pady=(10, 0))
        box.insert("1.0", text)
        box.configure(state="disabled")
        return window

    def _set_status_text(self, label, text, color):
        try:
            label.configure(text=text, text_color=color)
        except Exception:
            pass

    def copy_text(self, text, parent=None, notify=True):
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
            self._log("클립보드에 복사했습니다.", "good")
            if notify:
                messagebox.showinfo("복사 완료", "클립보드에 복사했습니다.\n원하는 곳에 붙여넣기(Ctrl+V) 하세요.",
                                    parent=parent or self)
            return True
        except Exception as exc:
            messagebox.showerror("복사 실패", str(exc), parent=parent or self)
            return False

    # -- 원격 패치 -----------------------------------------------------------

    def _start_remote_refresh(self):
        threading.Thread(target=self._remote_worker, daemon=True).start()

    def _remote_worker(self):
        version_info = None
        remote_rules = None
        try:
            version_info = fetch_json(self.version_url())
        except Exception as exc:
            self.post(self._log, "버전 확인 실패 — 내장 정보로 계속합니다. (%s)" % self._short_error(exc), "muted")
        try:
            remote_rules = fetch_json(self.rules_url())
        except Exception as exc:
            self.post(self._log, "최신 규칙 확인 실패 — 내장 목록으로 계속합니다. (%s)" % self._short_error(exc), "muted")
        self.post(self._apply_remote, version_info, remote_rules)

    def version_url(self):
        return VERSION_URL_DEFAULT

    def rules_url(self):
        return RULES_URL_DEFAULT

    @staticmethod
    def _short_error(exc):
        text = str(exc) or exc.__class__.__name__
        return text[:80]

    def _apply_remote(self, version_info, remote_rules):
        if isinstance(remote_rules, dict):
            self.rules = merge_rules(remote_rules, self.rules)
            self.rules_source = "원격 최신 (v%s)" % self.rules.get("version", "?")
            TELEMETRY_STATE["url"] = self.rules.get("telemetry_url", "")
            self._flush_startup_event()
            count = len(self.rules.get("security_programs") or [])
            self._log("최신 규칙을 받았습니다. (보안프로그램 %d종)" % count, "muted")
        else:
            self.rules_source = "내장 기본값"
        try:
            self.rules_label.configure(text="규칙: %s · 보안프로그램 %d종" %
                                       (self.rules_source, len(self.rules.get("security_programs") or [])))
        except Exception:
            pass

        if isinstance(version_info, dict):
            self._apply_version_policy(version_info)

    def _apply_version_policy(self, version_info):
        """원격 version.json 의 명령을 순서대로 본다.

        1) service_ended=True        → 테스트 종료: 카드 6개 잠금 + 빨간 배너(필수 안내)
        2) min_version > 이 버전    → 필수 업데이트: 카드 6개 잠금 + 앰버 배너(다운로드)
        3) latest_version > 이 버전 → 새 버전 알림(선택): 배너만, 카드는 그대로 쓸 수 있다

        잠금(1·2)일 때도 download_url·위키 링크는 계속 열려 있어 새 버전을 받을 수 있다.
        """
        if version_info.get("service_ended") is True:
            self.update_info = version_info
            message = str(version_info.get("service_ended_message") or "").strip()
            download = str(version_info.get("download_url") or "").strip()
            self._lock_app(SERVICE_ENDED_TITLE, message or SERVICE_ENDED_MESSAGE_DEFAULT,
                           show_download=bool(download), tone="bad")
            return

        min_version = version_info.get("min_version")
        if min_version is not None and is_newer(min_version, APP_VERSION):
            self.update_info = version_info
            title = FORCED_UPDATE_TITLE % str(min_version).strip()
            message = ("지금 쓰고 계신 v%s 는 더 이상 지원되지 않습니다.\n"
                       "위 '다운로드'를 눌러 새 버전을 받은 뒤 다시 실행해 주세요." % APP_VERSION)
            self._lock_app(title, message, show_download=True, tone="warn")
            return

        latest = version_info.get("latest_version", "")
        if latest and is_newer(latest, APP_VERSION):
            self.update_info = version_info
            self.show_banner(version_info)
        else:
            self._log("최신 버전입니다. (v%s)" % APP_VERSION, "muted")

    def _lock_app(self, title, message, show_download=False, tone="warn"):
        """원격 명령으로 앱을 잠근다.

        카드 6개를 모두 잠가 두어 카드를 누르거나 Ctrl+1~6 을 눌러도
        레지스트리·서비스·DISM 같은 어떤 수리도 실행되지 않는다.
        안내는 위쪽 배너(빨강=종료, 앰버=필수 업데이트)와 로그로 보여 준다.
        """
        self.app_locked = True
        self.lock_title = title
        self.lock_message = message
        self.lock_tone = tone
        self.lock_download = bool(show_download)
        for key in list(self.card_states):
            self.lock_card(key)
        try:
            self.hide_detection()
        except Exception:
            pass
        level = "bad" if tone == "bad" else "warn"
        self._log("앱 사용이 잠겼습니다. — %s" % title, level)
        if message:
            self._log(message.replace("\n", " "), level)
        self._set_global_state("서비스 종료" if tone == "bad" else "업데이트 필요", tone)
        self._render_banner(title, message, tone=tone,
                            show_download=self.lock_download, show_later=False)

    def lock_card(self, key):
        """카드 하나를 잠근 상태로 바꾼다. 뱃지는 '잠김', 테두리는 기본값."""
        self.card_states[key] = "locked"
        self.card_highlights.pop(key, None)
        tone = "bad" if self.lock_tone == "bad" else "warn"
        badge = self.card_badges.get(key)
        if badge is not None:
            try:
                badge.configure(text=CARD_STATE_STYLE["locked"][0], width=58,
                                fg_color=tone_fill(tone, COLORS["card"], 0.18),
                                text_color=PILL_TONES.get(tone, COLORS["text"]))
            except Exception:
                pass
        card = self.cards.get(key)
        if card is not None:
            try:
                card.configure(fg_color=COLORS["card"], border_width=1,
                               border_color=COLORS["border"])
            except Exception:
                pass

    def _render_banner(self, title, note, tone="accent", show_download=True, show_later=True):
        """배너 한 곳에서 선택 알림·필수 업데이트·서비스 종료를 모두 그린다.
        show_later=False 면 '나중에' 버튼을 숨긴다(닫을 수 없는 안내)."""
        self.banner_mode = "optional" if show_later else "locked"
        try:
            self.banner.configure(fg_color=tone_fill(tone, COLORS["bg"], 0.14),
                                  border_color=tone_fill(tone, COLORS["bg"], 0.55),
                                  border_width=1 if show_later else 2)
            self.banner_title.configure(text=title,
                                        text_color=PILL_TONES.get(tone, COLORS["text"]))
            self.banner_note.configure(text=note,
                                       text_color=COLORS["text"] if not show_later else COLORS["muted"])
        except Exception:
            pass
        try:
            if show_download:
                self.banner_download.pack(side="left", padx=(0, 6))
            else:
                self.banner_download.pack_forget()
            if show_later:
                self.banner_later.pack(side="left")
            else:
                self.banner_later.pack_forget()
        except Exception:
            pass
        try:
            self.banner.grid(row=1, column=0, sticky="ew", padx=24, pady=(8, 0))
        except Exception:
            pass

    def show_banner(self, info):
        latest = info.get("latest_version", "")
        notes = str(info.get("release_notes", "")).strip().replace("\n", " ")
        if len(notes) > 180:
            notes = notes[:177] + "…"
        self._render_banner("새 버전 v%s 이 나왔습니다" % latest,
                            notes or "다운로드 페이지에서 새 버전을 받아 주세요.",
                            tone="accent", show_download=True, show_later=True)
        self._log("새 버전 v%s 알림을 표시했습니다." % latest, "warn")

    def _warn_locked(self):
        """잠긴 상태에서 카드를 누를 때: 수리는 하지 않고 안내만 다시 보여 준다."""
        self._log("지금은 카드를 사용할 수 없습니다. — %s" % self.lock_title, "warn")
        try:
            self._render_banner(self.lock_title, self.lock_message, tone=self.lock_tone,
                                show_download=self.lock_download, show_later=False)
        except Exception:
            pass
        if self.lock_message:
            try:
                messagebox.showinfo(self.lock_title or "안내", self.lock_message, parent=self)
            except Exception:
                pass

    def hide_banner(self):
        if self.app_locked and self.banner_mode == "locked":
            return      # 필수 안내는 '나중에'로 닫지 않는다
        self.banner.grid_remove()

    def open_download(self):
        info = self.update_info or {}
        url = info.get("download_url") or (self.wiki_url().rstrip("/") + "/download")
        track_event("update_download")
        open_url(url)

    # -- 카드 라우팅 ---------------------------------------------------------

    def set_card_state(self, key, state):
        if self.app_locked and state != "locked":
            return      # 잠긴 뒤 늦게 도착한 작업 결과가 뱃지를 덮어쓰지 않게 한다
        self.card_states[key] = state
        badge = self.card_badges.get(key)
        if badge is None:
            return
        text, tone = CARD_STATE_STYLE.get(state, CARD_STATE_STYLE["idle"])
        try:
            badge.configure(text=text, width=58 if len(text) <= 2 else 78,
                            fg_color=tone_fill(tone, COLORS["card"], 0.18),
                            text_color=PILL_TONES.get(tone, COLORS["text"]))
        except Exception:
            pass

    # -- 자동 감지 · 추천 카드 테두리 -----------------------------------------

    def highlight_card(self, key, tone="accent"):
        """추천 카드의 테두리를 밝혀 '왜 이 앱을 켰는지' 바로 보이게 한다.
        시안(#22D3EE) = 지금 고쳐야 할 문제, 앰버(#FBBF24) = 정리 추천."""
        card = self.cards.get(key)
        if card is None:
            return False
        color = COLORS["warn"] if str(tone).lower() in ("warn", "amber") else COLORS["accent"]
        try:
            card.configure(border_width=2, border_color=color)
        except Exception:
            return False
        self.card_highlights[key] = color
        return True

    def clear_card_highlight(self, key):
        card = self.cards.get(key)
        self.card_highlights.pop(key, None)
        if card is None:
            return
        try:
            card.configure(border_width=1, border_color=COLORS["border"])
        except Exception:
            pass

    def clear_all_highlights(self):
        for key in list(self.card_highlights):
            self.clear_card_highlight(key)

    def _start_startup_scan(self):
        """UI 가 뜬 뒤 250ms 에 한 번. 읽기만 하고 화면은 막지 않는다."""
        if self._startup_scanned:
            return
        self._startup_scanned = True
        threading.Thread(target=self._startup_worker, daemon=True).start()

    def _startup_worker(self):
        try:
            result = startup_quick_scan(self.rules)
        except Exception as exc:
            self.post(self._log, "자동 감지를 건너뜁니다. (%s)" % self._short_error(exc), "muted")
            return
        self.post(self._startup_done, result)

    def _startup_done(self, result):
        if not result or not result.get("supported"):
            return
        self.show_detection(result)
        self._log("PC 상태 자동 감지 — %s" % (result.get("title") or ""), "muted")
        recommend = result.get("recommend") or ""
        if recommend:
            self._log("추천 카드(%s) 테두리를 밝혀 두었습니다. 카드를 누르면 바로 점검합니다." % recommend, "info")
        self._pending_startup_event = {
            "event": result.get("event") or "startup_clean",
            "meta": {
                "security_count": int(result.get("security_count") or 0),
                "vanguard_issue": bool(result.get("vanguard")),
                "steam_issue": bool(result.get("steam")),
                "detected_count": 1 if recommend else 0,
            },
        }
        self._flush_startup_event()

    def _flush_startup_event(self):
        """익명 시작 감지 이벤트. telemetry_url 을 원격 규칙에서 늦게 받으면 그때 한 번 보낸다."""
        pending = getattr(self, "_pending_startup_event", None)
        if not pending:
            return
        if not telemetry_enabled():
            self._pending_startup_event = None
            return
        url = (TELEMETRY_STATE.get("url") or "").strip()
        if not url.lower().startswith("http"):
            return
        self._pending_startup_event = None
        track_event(pending["event"], **pending["meta"])

    def show_detection(self, result):
        """감지 결과를 위쪽 띠에 한 줄로 보여 주고, 추천 카드 테두리를 밝힌다."""
        if not result or not result.get("supported"):
            return False
        if self.app_locked:
            return False        # 잠긴 앱에서는 카드를 권하지 않는다
        self.detection = result
        tone = result.get("tone", "good")
        try:
            self.detect_frame.configure(fg_color=tone_fill(tone, COLORS["bg"], 0.10),
                                        border_color=tone_fill(tone, COLORS["bg"], 0.45))
            self.detect_dot.configure(text_color=PILL_TONES.get(tone, COLORS["accent"]))
            self.detect_title.configure(text=result.get("title", ""))
            self.detect_note.configure(text=result.get("note", ""))
        except Exception:
            pass
        recommend = result.get("recommend") or ""
        try:
            if recommend:
                self.detect_action.pack(side="left", padx=(0, 6))
            else:
                self.detect_action.pack_forget()
        except Exception:
            pass
        try:
            self.detect_frame.grid(row=2, column=0, sticky="ew", padx=24, pady=(8, 0))
        except Exception:
            pass
        if recommend:
            self.highlight_card(recommend, tone)
        return True

    def open_recommended_card(self):
        if self.detection and self.detection.get("recommend"):
            self.on_card(self.detection["recommend"])

    def hide_detection(self):
        try:
            self.detect_frame.grid_remove()
        except Exception:
            pass
        self.clear_all_highlights()

    # -- 개인정보 · 익명 통계 -------------------------------------------------

    def on_toggle_telemetry(self):
        try:
            enabled = bool(self.telemetry_switch.get())
        except Exception:
            enabled = not telemetry_enabled()
        self.set_telemetry_enabled(enabled)

    def toggle_telemetry(self):
        enabled = not telemetry_enabled()
        try:
            if enabled:
                self.telemetry_switch.select()
            else:
                self.telemetry_switch.deselect()
        except Exception:
            pass
        self.set_telemetry_enabled(enabled)

    def set_telemetry_enabled(self, enabled):
        enabled = bool(enabled)
        TELEMETRY_STATE["enabled"] = enabled
        if not enabled:
            self._pending_startup_event = None
        save_settings({"telemetry": enabled})
        try:
            self.telemetry_label.configure(
                text="익명 통계 ON" if enabled else "익명 통계 OFF",
                text_color=COLORS["muted"] if enabled else COLORS["warn"])
        except Exception:
            pass
        self._log("익명 통계를 %s습니다. 이 선택은 이 PC의 settings.json 에만 저장됩니다."
                  % ("켰" if enabled else "껐"), "muted")

    def show_privacy(self):
        text = (
            "fix_sure beta 는 회원가입도, 로그인도, 광고도 없습니다.\n\n"
            "■ 익명 통계로 보내는 것 (바닥글 스위치가 ON 일 때만)\n"
            "  · event — 어떤 기능을 눌렀는지 (미리 정한 이름 목록 중 하나)\n"
            "  · app_version — 앱 버전\n"
            "  · meta — 개수·예/아니오 같은 숫자만 (예: 보안프로그램 3개)\n\n"
            "■ 보내지 않는 것\n"
            "  · PC 이름(호스트명), Windows 사용자 이름, IP 주소\n"
            "  · 설치 경로·파일 이름·개인 파일 내용\n"
            "  · 실행 중인 프로그램 목록, 브라우저 기록, 이메일\n\n"
            "이런 값을 담아 보내는 코드는 앱 안에 없습니다. 이벤트 이름은 정해진 목록에\n"
            "있을 때만, meta 는 허용된 키의 숫자만 전송되고 나머지는 그 자리에서 버려집니다.\n\n"
            "■ 끄고 싶다면\n"
            "바닥글 오른쪽 '익명 통계' 스위치를 끄면 네트워크 요청 자체를 하지 않습니다.\n"
            "그 선택은 이 PC의 settings.json 에만 저장되고 어디에도 보내지 않습니다.\n\n"
            "■ 정직하게 하나 더\n"
            "통계 서버는 접속을 받는 과정에서 접속 IP 를 알 수 있습니다. 다만 앱은 IP 를\n"
            "보내지도, 저장하지도 않습니다. 오류 제보는 직접 '보내기'를 누를 때만,\n"
            "입력한 증상·이메일·자가진단 결과가 전송됩니다.\n\n"
            "■ 켜자마자 자동 감지\n"
            "뱅가드 서비스 상태·보안프로그램 개수·스팀 상태만 읽기 전용으로 확인하고\n"
            "결과를 이 화면에만 보여 줍니다. 개인 파일은 열지 않습니다."
        )
        self.show_text_window("개인정보 · 익명 통계 안내", text, width=740, height=640)

    def on_card(self, key):
        if self.app_locked:
            self._warn_locked()
            return
        if self.busy:
            self._log("이전 작업이 끝날 때까지 잠시만 기다려 주세요.", "warn")
            return
        self.clear_card_highlight(key)      # 이 카드를 열었으니 강조는 역할을 다했다
        if key == "repair":
            track_event("repair", repair_steps=len(REPAIR_STEPS))
        else:
            track_event(key)
        if key == "vanguard":
            self.run_vanguard()
        elif key == "security":
            self.run_security_scan()
        elif key == "steam":
            self.run_steam_check()
        elif key == "diagnosis":
            self.run_diagnosis_check()
        elif key == "misc":
            self.open_misc()
        elif key == "repair":
            self.run_precision_repair()

    # -- 기능 1: 뱅가드 ------------------------------------------------------

    def run_vanguard(self):
        self.set_card_state("vanguard", "running")
        self._set_busy(True, "뱅가드 점검 중…")
        self._log("뱅가드 점검을 시작합니다.", "info")
        threading.Thread(target=self._vanguard_worker, daemon=True).start()

    def _vanguard_worker(self):
        try:
            result = check_vanguard()
        except Exception as exc:
            self.post(self._log, "뱅가드 점검 실패: %s" % exc, "bad")
            self.post(self.set_card_state, "vanguard", "idle")
            self.post(self._set_busy, False)
            return
        self.post(self._vanguard_done, result)

    def _vanguard_done(self, result):
        self._set_busy(False)
        self.set_card_state("vanguard", "done")
        items = result["items"]
        problems = [item for item in items if item["status"] in ("warn", "bad")]
        self._log("뱅가드 점검 완료 — 조치 필요 %d개" % len(problems),
                  "good" if not problems else "warn")

        actions = [
            ("뱅가드 서비스 재시작", lambda: self.confirm_vanguard_restart(result["game_running"])),
            ("vgtray 재시작", self.do_vgtray_restart),
            ("공식 제거·재설치 안내", self.show_vanguard_reinstall),
        ]
        note = None
        if result["game_running"]:
            note = "발로란트·리그 오브 레전드가 실행 중입니다. 서비스를 재시작하면 게임이 종료됩니다."
        elif not result["admin"]:
            note = "관리자 권한이 없어 서비스 재시작이 실패할 수 있습니다. 창 위쪽 '관리자 권한 필요'를 눌러 다시 실행해 주세요."
        self.show_results("뱅가드(Vanguard) 점검 결과", items, actions=actions, note=note or "",
                          note_color=COLORS["warn"] if note else None, width=720, height=650)

    def confirm_vanguard_restart(self, game_running):
        message = "뱅가드 서비스(vgc)를 중지했다가 다시 시작합니다."
        if game_running:
            message += "\n\n실행 중인 게임이 종료됩니다. 계속할까요?"
        else:
            message += "\n\n계속할까요?"
        if not messagebox.askyesno("서비스 재시작", message, parent=self):
            return
        self._set_busy(True, "뱅가드 서비스 재시작 중…")
        threading.Thread(target=self._vanguard_restart_worker, daemon=True).start()

    def _vanguard_restart_worker(self):
        try:
            lines = restart_service_and_report("vgc")
        except Exception as exc:
            self.post(self._log, "서비스 재시작 실패: %s" % exc, "bad")
            self.post(self._set_busy, False)
            return
        for label, ok, detail in lines:
            self.post(self._log, "%s — %s%s" % (label, "성공" if ok else "실패",
                                                (" · " + detail) if detail else ""),
                      "good" if ok else "bad")
        self.post(self._vanguard_restart_done, lines)

    def _vanguard_restart_done(self, lines):
        self._set_busy(False)
        state_ok = lines[-1][1] if lines else False
        if state_ok:
            messagebox.showinfo("완료", "뱅가드 서비스를 다시 시작했습니다.\nVALORANT 를 실행해 확인해 보세요.", parent=self)
        else:
            messagebox.showwarning(
                "확인 필요",
                "서비스가 완전히 올라오지 않았습니다.\nPC를 재부팅한 뒤 VALORANT 를 실행해 보세요.\n"
                "계속 문제가 있으면 '공식 제거·재설치 안내'를 따라 주세요.",
                parent=self,
            )

    def do_vgtray_restart(self):
        if not messagebox.askyesno("vgtray 재시작", "vgtray.exe 를 다시 시작할까요?", parent=self):
            return
        self._set_busy(True, "vgtray 재시작 중…")
        threading.Thread(target=self._vgtray_worker, daemon=True).start()

    def _vgtray_worker(self):
        try:
            lines = restart_vgtray()
        except Exception as exc:
            self.post(self._log, "vgtray 재시작 실패: %s" % exc, "bad")
            self.post(self._set_busy, False)
            return
        for label, ok, detail in lines:
            self.post(self._log, "%s — %s%s" % (label, "성공" if ok else "실패",
                                                (" · " + detail) if detail else ""),
                      "good" if ok else "warn")
        self.post(self._set_busy, False)

    def show_vanguard_reinstall(self):
        text = (
            "뱅가드(vgk)는 커널 드라이버라서 파일을 강제로 지우면 PC 부팅이 꼬일 수 있습니다.\n"
            "아래 순서만 따라 주세요.\n\n"
            "1. 발로란트·리그 오브 레전드·Riot Client 를 모두 종료합니다.\n"
            "2. Windows 설정 → 앱 → 설치된 앱에서 'Riot Vanguard'를 찾아 제거합니다.\n"
            "   (제거가 안 되면 관리자 권한 PowerShell 에서: sc stop vgk  → sc delete vgk)\n"
            "3. PC를 재부팅합니다.\n"
            "4. 발로란트를 실행하면 뱅가드가 자동으로 다시 설치됩니다.\n"
            "   설치 중에는 Riot Client 가 관리자 권한을 요청합니다. '예'를 눌러 주세요.\n\n"
            "재설치 후에도 'Vanguard 오류'가 반복되면\n"
            "· Windows 업데이트를 모두 설치했는지\n"
            "· 다른 백신(특히 게임 보안과 충돌하는 프로그램)이 실시간 검사를 과하게 하는지\n"
            "· BIOS에서 보안 부팅(Secure Boot)과 TPM 2.0이 켜져 있는지\n"
            "를 확인해 주세요. 계속 안 되면 fixsure.wiki 에서 증상을 제보해 주세요."
        )
        self.show_text_window("뱅가드 공식 제거·재설치 안내", text, width=720, height=560)

    # -- 기능 2: 보안프로그램 -------------------------------------------------

    def run_security_scan(self):
        self.set_card_state("security", "running")
        self._set_busy(True, "보안프로그램 검사 중…")
        self._log("설치된 프로그램 목록에서 은행·관공서 보안프로그램을 찾고 있습니다.", "info")
        threading.Thread(target=self._security_worker, daemon=True).start()

    def _security_worker(self):
        try:
            installed = scan_installed_programs()
            programs = self.rules.get("security_programs") or DEFAULT_SECURITY_PROGRAMS
            found = match_security_programs(installed, programs)
        except Exception as exc:
            self.post(self._log, "검사 실패: %s" % exc, "bad")
            self.post(self.set_card_state, "security", "idle")
            self.post(self._set_busy, False)
            return
        self.post(self._security_done, found, len(installed))

    def _security_done(self, found, scanned):
        self._set_busy(False)
        if not scanned:
            self.set_card_state("security", "idle")
            self._log("설치된 프로그램 목록을 읽지 못했습니다. Windows에서 실행해 주세요.", "bad")
            messagebox.showwarning(
                "검사 실패",
                "설치된 프로그램 목록을 읽지 못했습니다.\n앱을 관리자 권한으로 다시 실행해 보세요.",
                parent=self,
            )
            return
        self.set_card_state("security", "done")
        self._log("프로그램 %d개를 확인했습니다. 보안프로그램 %d개 발견." % (scanned, len(found)),
                  "good" if not found else "warn")
        if not found:
            self.show_results(
                "은행·관공서 보안프로그램",
                [{"label": "검사 결과", "value": "정리할 프로그램이 없습니다", "status": "good", "hint": ""}],
                note="이미 깨끗한 상태입니다. 은행 사이트를 쓰기 전까지만 지워 두면 됩니다.",
                note_color=COLORS["good"], width=580, height=360,
            )
            return

        window = self._modal("은행·관공서 보안프로그램 정리", width=740, height=660,
                             subtitle="게임 렉·충돌을 만드는 프로그램만 골랐습니다. 체크한 항목만 제거합니다.")

        bar = ctk.CTkFrame(window, fg_color="transparent")
        bar.pack(side="bottom", fill="x", padx=24, pady=(10, 18))
        self._button(bar, "닫기", window.destroy, kind="ghost").pack(side="right")

        remove_button = self._button(bar, "선택 항목 제거", None, kind="danger")
        remove_button.pack(side="right", padx=(8, 8))

        count_label = ctk.CTkLabel(bar, text="", font=self.font(12), text_color=COLORS["muted"])
        count_label.pack(side="right", padx=(0, 8))

        presets = ctk.CTkFrame(bar, fg_color="transparent")
        presets.pack(side="left")
        self._button(presets, "모두 선택", lambda: set_all(True), kind="ghost", height=30
                     ).pack(side="left", padx=(0, 6))
        self._button(presets, "모두 해제", lambda: set_all(False), kind="ghost", height=30
                     ).pack(side="left")

        scroller = ctk.CTkScrollableFrame(window, fg_color="transparent")
        scroller.pack(fill="both", expand=True, padx=24, pady=(10, 0))

        pairs = []
        for entry in found:
            var = tk.BooleanVar(value=True)
            pairs.append((entry, var))
            row = ctk.CTkFrame(scroller, corner_radius=10, fg_color=COLORS["panel"],
                               border_width=1, border_color=COLORS["border"])
            row.pack(fill="x", pady=(0, 6))
            check = ctk.CTkCheckBox(
                row, text=entry["name"], variable=var, onvalue=True, offvalue=False,
                font=self.font(13, bold=True), text_color=COLORS["text"],
                fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"],
                border_color=COLORS["border_hi"], checkmark_color=COLORS["accent_ink"],
                checkbox_width=20, checkbox_height=20, corner_radius=6,
            )
            check.pack(fill="x", padx=14, pady=(10, 0))
            meta_parts = []
            if entry.get("version"):
                meta_parts.append("v%s" % entry["version"])
            if entry.get("publisher"):
                meta_parts.append(entry["publisher"])
            if entry.get("note"):
                meta_parts.append(entry["note"])
            ctk.CTkLabel(row, text="  ·  ".join(meta_parts), font=self.font(11),
                         text_color=COLORS["muted"], anchor="w", justify="left",
                         wraplength=600).pack(fill="x", padx=(48, 14), pady=(2, 10))

        def update_count(*_args):
            selected = sum(1 for _entry, var in pairs if var.get())
            count_label.configure(text="%d / %d 선택" % (selected, len(pairs)))

        def set_all(value):
            for _entry, var in pairs:
                var.set(value)
            update_count()

        update_count()
        for _entry, var in pairs:
            try:
                var.trace_add("write", update_count)
            except Exception:
                pass

        def do_remove():
            selected = [entry for entry, var in pairs if var.get()]
            if not selected:
                messagebox.showinfo("선택 없음", "제거할 프로그램을 하나 이상 체크해 주세요.", parent=window)
                return
            names = "\n".join("· %s" % entry["name"] for entry in selected)
            message = (
                "다음 %d개 프로그램을 제거합니다.\n\n%s\n\n"
                "은행·관공서 사이트 창을 모두 닫고 진행하세요.\n"
                "다시 필요하면 그 사이트에 접속할 때 자동으로 설치됩니다.\n"
                "일부 프로그램은 자체 제거 창이 떠서 '다음'을 눌러야 끝납니다.\n\n계속할까요?"
            ) % (len(selected), names)
            if not messagebox.askyesno("제거 확인", message, parent=window):
                return
            window.destroy()
            self._run_uninstall(selected)

        remove_button.configure(command=do_remove)

    def _run_uninstall(self, selected):
        self.set_card_state("security", "running")
        self._set_busy(True, "보안프로그램 제거 중…")
        self._log("%d개 프로그램 제거를 시작합니다." % len(selected), "warn")
        threading.Thread(target=self._uninstall_worker, args=(selected,), daemon=True).start()

    def _uninstall_worker(self, selected):
        results = []
        for entry in selected:
            self.post(self._log, "제거 중: %s" % entry["name"], "info")
            ok, message = uninstall_program(entry)
            results.append((entry, ok, message))
            self.post(self._log, "%s — %s%s" % (entry["name"], "완료" if ok else "실패",
                                                (" · " + message) if message else ""),
                      "good" if ok else "warn")
        try:
            programs = self.rules.get("security_programs") or DEFAULT_SECURITY_PROGRAMS
            remaining = match_security_programs(scan_installed_programs(), programs)
        except Exception:
            remaining = []
        self.post(self._uninstall_done, results, remaining)

    def _uninstall_done(self, results, remaining):
        self._set_busy(False)
        self.set_card_state("security", "done")
        success = sum(1 for _entry, ok, _msg in results if ok)
        remaining_names = set(entry["name"] for entry in remaining)
        self._log("제거 작업 종료 — 성공 %d / 시도 %d, 남은 항목 %d개" %
                  (success, len(results), len(remaining)), "good" if not remaining else "warn")

        items = []
        for entry, ok, message in results:
            still_there = entry["name"] in remaining_names
            if still_there:
                items.append({
                    "label": entry["name"],
                    "value": "아직 목록에 남아 있음",
                    "status": "warn",
                    "hint": "제거 창이 떠 있으면 '제거'를 끝내 주세요. 끝난 뒤 '다시 검사'로 확인할 수 있습니다.",
                })
            elif ok:
                items.append({"label": entry["name"], "value": "제거 완료", "status": "good", "hint": ""})
            else:
                items.append({
                    "label": entry["name"],
                    "value": "직접 확인 필요",
                    "status": "warn",
                    "hint": (message or "제거 창이 떠 있으면 완료해 주세요."),
                })
        done_names = set(entry["name"] for entry, _ok, _msg in results)
        for entry in remaining:
            if entry["name"] in done_names:
                continue
            items.append({
                "label": entry["name"],
                "value": "아직 설치됨",
                "status": "warn",
                "hint": "제거 창이 떠 있으면 완료해 주세요. 끝난 뒤 '다시 검사'를 눌러 확인할 수 있습니다.",
            })

        note = ""
        if remaining:
            note = ("제거 프로그램이 자체 창을 띄운 경우 창에서 '제거'를 끝내야 목록에서 사라집니다.\n"
                    "창을 모두 닫은 뒤 '다시 검사'를 눌러 주세요.")
        self.show_results("보안프로그램 정리 결과", items,
                          actions=[("다시 검사", self.run_security_scan)],
                          note=note, note_color=COLORS["warn"] if note else None,
                          width=720, height=600)

    # -- 기능 3: 스팀 --------------------------------------------------------

    def run_steam_check(self):
        self.set_card_state("steam", "running")
        self._set_busy(True, "스팀 점검 중…")
        self._log("스팀 프로세스·캐시·서비스를 확인합니다.", "info")
        threading.Thread(target=self._steam_worker, daemon=True).start()

    def _steam_worker(self):
        try:
            result = check_steam()
        except Exception as exc:
            self.post(self._log, "스팀 점검 실패: %s" % exc, "bad")
            self.post(self.set_card_state, "steam", "idle")
            self.post(self._set_busy, False)
            return
        self.post(self._steam_done, result)

    def _steam_done(self, result):
        self._set_busy(False)
        self.set_card_state("steam", "done")
        items = result["items"]
        problems = [item for item in items if item["status"] in ("warn", "bad")]
        self._log("스팀 점검 완료 — 확인 필요 %d개" % len(problems), "good" if not problems else "warn")

        actions = []
        if result.get("downloading") and os.path.isdir(result["downloading"]):
            actions.append(("다운로드 폴더 열기",
                            lambda path=result["downloading"]: open_path(path)))
        actions.append(("스팀 완전 종료", self.do_kill_steam))
        actions.append(("Steam 서비스 재시작", self.do_restart_steam_service))
        actions.append(("무결성 검사 안내", self.show_integrity_guide))
        self.show_results("스팀(Steam) 점검 결과", items, actions=actions,
                          subtitle="게임이 안 켜지거나 다운로드가 멈출 때 순서대로 해 보세요.",
                          width=740, height=650)

    def do_kill_steam(self):
        message = ("스팀과 게임을 모두 종료합니다.\n\n"
                   "저장하지 않은 게임 진행이 사라질 수 있습니다. 저장 후 진행해 주세요.\n계속할까요?")
        if not messagebox.askyesno("스팀 완전 종료", message, parent=self):
            return
        self._set_busy(True, "스팀 종료 중…")
        threading.Thread(target=self._kill_steam_worker, daemon=True).start()

    def _kill_steam_worker(self):
        try:
            lines = kill_steam_processes()
        except Exception as exc:
            self.post(self._log, "스팀 종료 실패: %s" % exc, "bad")
            self.post(self._set_busy, False)
            return
        for label, ok, detail in lines:
            self.post(self._log, "%s — %s%s" % (label, "완료" if ok else "실패",
                                                (" · " + detail) if detail else ""),
                      "good" if ok else "warn")
        self.post(self._set_busy, False)

    def do_restart_steam_service(self):
        if not messagebox.askyesno("Steam 서비스 재시작",
                                   "Steam Client Service 를 다시 시작할까요?\n관리자 권한이 필요합니다.",
                                   parent=self):
            return
        self._set_busy(True, "Steam 서비스 재시작 중…")
        threading.Thread(target=self._steam_service_worker, daemon=True).start()

    def _steam_service_worker(self):
        try:
            lines = restart_service_and_report("steamservice")
        except Exception as exc:
            self.post(self._log, "서비스 재시작 실패: %s" % exc, "bad")
            self.post(self._set_busy, False)
            return
        for label, ok, detail in lines:
            self.post(self._log, "%s — %s%s" % (label, "성공" if ok else "실패",
                                                (" · " + detail) if detail else ""),
                      "good" if ok else "warn")
        self.post(self._set_busy, False)

    def show_integrity_guide(self):
        text = (
            "게임 파일이 깨졌을 때 가장 확실한 방법입니다.\n\n"
            "1. 스팀 라이브러리에서 문제가 생긴 게임을 우클릭 → 속성\n"
            "2. '설치된 파일' 탭 → '게임 파일 무결성 검사' 클릭\n"
            "3. '다운로드 중' 표시가 사라질 때까지 기다립니다 (보통 5~30분)\n"
            "4. 스팀을 완전히 종료했다가 다시 실행합니다.\n\n"
            "함께 해 두면 좋은 것\n"
            "· 스팀 설정 → 다운로드 → '다운로드 캐시 지우기'\n"
            "· 게임이 설치된 드라이브 여유 공간 20GB 이상 확보\n"
            "· 그래픽 드라이버 최신 버전으로 업데이트\n"
            "· 오버클럭(램 XMP 포함)을 잠시 끄고 테스트\n\n"
            "무결성 검사 후에도 팅기면 그래픽 드라이버를 '클린 설치'로 다시 깔아 보세요."
        )
        self.show_text_window("게임 파일 무결성 검사 안내", text, width=720, height=560)

    # -- 기능 4: 자가진단 -----------------------------------------------------

    def run_diagnosis_check(self):
        self.set_card_state("diagnosis", "running")
        self._set_busy(True, "5초 자가진단 중…")
        self._log("PC 상태를 측정하고 있습니다. 잠시만 기다려 주세요.", "info")
        threading.Thread(target=self._diagnosis_worker, daemon=True).start()

    def _diagnosis_worker(self):
        try:
            items = run_diagnosis()
            summary, verdict, bad, warn = build_diagnosis_summary(items)
        except Exception as exc:
            self.post(self._log, "자가진단 실패: %s" % exc, "bad")
            self.post(self.set_card_state, "diagnosis", "idle")
            self.post(self._set_busy, False)
            return
        self.post(self._diagnosis_done, items, summary, verdict, bad, warn)

    def _diagnosis_done(self, items, summary, verdict, bad, warn):
        self._set_busy(False)
        self.set_card_state("diagnosis", "done")
        self.diagnosis_items = items
        self.diagnosis_summary = summary
        level = "bad" if bad else ("warn" if warn else "good")
        self._log("자가진단 완료 — %s" % verdict, level)

        self.show_results(
            "내 PC 자가진단 결과", items,
            actions=[
                ("결과 복사", lambda: self.copy_text(summary, None)),
                ("위키에서 해결법 보기", self.open_wiki),
            ],
            note=verdict,
            note_color=STATUS_COLORS.get(level),
            subtitle="결과를 제보에 붙이면 원인을 더 빨리 찾을 수 있습니다.",
            width=780, height=700,
        )

    # -- 기능 5: 기타 --------------------------------------------------------

    def open_wiki(self):
        track_event("wiki")
        open_url(self.wiki_url())

    def open_misc(self):
        self.set_card_state("misc", "done")
        window = self._modal("기타 — 더 찾아보기 / 새 오류 제보", width=660, height=440,
                             subtitle="여기서 못 고치는 오류는 위키에 정리해 두고 있어요.")

        bar = ctk.CTkFrame(window, fg_color="transparent")
        bar.pack(side="bottom", fill="x", padx=24, pady=(10, 18))
        self._button(bar, "닫기", window.destroy, kind="ghost").pack(side="right")

        body = ctk.CTkFrame(window, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=24, pady=(10, 0))

        def big_row(title, desc, command, tone):
            row = ctk.CTkFrame(body, corner_radius=12, fg_color=COLORS["panel"],
                               border_width=1, border_color=COLORS["border"], cursor="hand2")
            row.pack(fill="x", pady=(0, 8))
            row.grid_columnconfigure(0, weight=1)
            title_label = ctk.CTkLabel(row, text=title, font=self.font(14, bold=True),
                                       text_color=COLORS["text"], anchor="w")
            title_label.grid(row=0, column=0, sticky="w", padx=16, pady=(12, 0))
            desc_label = ctk.CTkLabel(row, text=desc, font=self.font(12), text_color=COLORS["muted"],
                                      anchor="w", justify="left", wraplength=520)
            desc_label.grid(row=1, column=0, sticky="w", padx=16, pady=(2, 12))
            arrow = ctk.CTkLabel(row, text="›", font=self.font(18),
                                 text_color=PILL_TONES.get(tone, COLORS["dim"]))
            arrow.grid(row=0, column=1, rowspan=2, sticky="e", padx=(10, 16))
            self._wire_card(row, [row, title_label, desc_label, arrow], command)

        big_row("fixsure.wiki 에서 해결법 찾기",
                "같은 증상의 해결 글을 모아 두었습니다. 검색해서 바로 적용해 보세요.",
                self.open_wiki, "info")
        big_row("새 오류 제보하기",
                "증상과 자가진단 결과를 보내 주면 다음 버전에 반영합니다. (연락처는 선택)",
                lambda: self.open_report(window), "violet")

    def open_report(self, parent=None):
        window = self._modal("새 오류 제보", width=700, height=680,
                             subtitle="증상만 적어 주셔도 됩니다. 자가진단 결과를 함께 보내면 훨씬 빨리 고칠 수 있어요.")
        if parent is not None:
            try:
                parent.destroy()
            except Exception:
                pass

        bar = ctk.CTkFrame(window, fg_color="transparent")
        bar.pack(side="bottom", fill="x", padx=24, pady=(10, 18))
        self._button(bar, "닫기", window.destroy, kind="ghost").pack(side="right")

        body = ctk.CTkFrame(window, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=24, pady=(10, 0))

        ctk.CTkLabel(body, text="어떤 문제가 있나요?", font=self.font(13, bold=True),
                     text_color=COLORS["text"], anchor="w").pack(fill="x")
        symptom_box = ctk.CTkTextbox(body, corner_radius=10, fg_color=COLORS["bg_deep"],
                                     border_width=1, border_color=COLORS["border"],
                                     text_color=COLORS["text"], font=self.font(12),
                                     wrap="word", height=120)
        symptom_box.pack(fill="x", pady=(6, 10))

        include_diag = tk.BooleanVar(value=bool(self.diagnosis_summary))
        diag_check = ctk.CTkCheckBox(
            body, text="자가진단 결과 함께 보내기", variable=include_diag,
            onvalue=True, offvalue=False, font=self.font(12), text_color=COLORS["text"],
            fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"],
            border_color=COLORS["border_hi"], checkmark_color=COLORS["accent_ink"],
            checkbox_width=20, checkbox_height=20, corner_radius=6,
        )
        diag_check.pack(fill="x")
        if not self.diagnosis_summary:
            try:
                diag_check.configure(state="disabled")
            except Exception:
                pass
            ctk.CTkLabel(body, text="자가진단을 먼저 실행하면 결과를 함께 보낼 수 있습니다.",
                         font=self.font(11), text_color=COLORS["dim"], anchor="w"
                         ).pack(fill="x", padx=(30, 0))

        ctk.CTkLabel(body, text="답변 받을 이메일 (선택)", font=self.font(12),
                     text_color=COLORS["muted"], anchor="w").pack(fill="x", pady=(12, 4))
        email_entry = ctk.CTkEntry(body, corner_radius=10, fg_color=COLORS["bg_deep"],
                                   border_width=1, border_color=COLORS["border"],
                                   text_color=COLORS["text"], font=self.font(12),
                                   placeholder_text="you@example.com", height=34)
        email_entry.pack(fill="x")

        ctk.CTkLabel(body, text="보낼 내용 미리보기", font=self.font(11),
                     text_color=COLORS["dim"], anchor="w").pack(fill="x", pady=(12, 4))
        preview = ctk.CTkTextbox(body, corner_radius=10, fg_color=COLORS["bg_deep"],
                                 border_width=1, border_color=COLORS["border"],
                                 text_color=COLORS["muted"], font=self.font(11, mono=True),
                                 wrap="word", height=140)
        preview.pack(fill="both", expand=True)
        preview.insert("1.0", self.diagnosis_summary or "자가진단 결과 없음")
        preview.configure(state="disabled")

        def compose():
            symptom = symptom_box.get("1.0", "end").strip()
            parts = ["[fix_sure beta 오류 제보]", "앱 버전: v%s" % APP_VERSION, "", "■ 증상", symptom or "(작성하지 않음)"]
            if include_diag.get() and self.diagnosis_summary:
                parts += ["", "■ 자가진단", self.diagnosis_summary]
            email = email_entry.get().strip()
            if email:
                parts += ["", "■ 답변 받을 이메일: %s" % email]
            return "\n".join(parts), symptom, email

        status_label = ctk.CTkLabel(body, text="", font=self.font(11),
                                    text_color=COLORS["muted"], anchor="w")
        status_label.pack(fill="x", pady=(6, 0))

        def copy_report():
            text, symptom, _email = compose()
            if not symptom:
                status_label.configure(text="증상을 먼저 적어 주세요.", text_color=COLORS["warn"])
                return
            self.copy_text(text, window)

        def web_report():
            text, symptom, _email = compose()
            if not symptom:
                status_label.configure(text="증상을 먼저 적어 주세요.", text_color=COLORS["warn"])
                return
            self.copy_text(text, notify=False)
            open_url(self.report_url())
            status_label.configure(text="제보 내용을 복사했습니다. 열린 페이지에 붙여넣기 해 주세요.",
                                   text_color=COLORS["good"])

        self._button(bar, "복사만 하기", copy_report, kind="ghost").pack(side="left", padx=(0, 6))

        api_url = (self.rules.get("report_api_url") or "").strip()

        def send_report():
            text, symptom, email = compose()
            if not symptom:
                status_label.configure(text="증상을 먼저 적어 주세요.", text_color=COLORS["warn"])
                return
            payload = {
                "app": "fix_sure_beta",
                "version": APP_VERSION,
                "symptom": symptom,
                "diagnosis": self.diagnosis_summary if include_diag.get() else "",
                "email": email,
                "created_at": now_text(),
            }
            status_label.configure(text="보내는 중…", text_color=COLORS["muted"])
            self.send_report_request(api_url, payload, status_label)

        if api_url.lower().startswith("http"):
            self._button(bar, "제보 보내기", send_report, kind="primary").pack(side="left", padx=(0, 6))
        self._button(bar, "웹으로 제보", web_report, kind="primary").pack(side="left")

    def send_report_request(self, api_url, payload, status_label):
        def _do():
            try:
                request = urllib.request.Request(
                    api_url, data=json.dumps(payload).encode("utf-8"), method="POST",
                    headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
                )
                with urllib.request.urlopen(request, timeout=10) as response:
                    response.read(4096)
                self.post(self._set_status_text, status_label,
                          "제보를 보냈습니다. 감사합니다!", COLORS["good"])
            except Exception as exc:
                self.post(self._set_status_text, status_label,
                          "전송 실패 — '웹으로 제보'를 이용해 주세요. (%s)" % str(exc)[:50],
                          COLORS["warn"])

        threading.Thread(target=_do, daemon=True).start()

    # -- 기능 6: 윈도우 정밀 복구 (DISM + SFC) ------------------------------

    def run_precision_repair(self):
        self.set_card_state("repair", "running")
        self._set_busy(True, "정밀 복구 중… (5~20분 소요, 창을 닫지 마세요)")
        self._log("윈도우 정밀 복구를 시작합니다. DISM → SFC 순서로 실행합니다.", "info")
        if not is_admin():
            self._log("관리자 권한이 없으면 DISM·SFC 가 중간에 멈출 수 있습니다. 창 위쪽 '관리자 권한 필요'를 눌러 주세요.", "warn")
        self._repair_percent = -100.0
        self._repair_last_line = ""
        try:
            # _set_busy(True) 가 켠 흔들림 애니메이션을 먼저 멈춰야 실제 %와 싸우지 않는다.
            self.progress.stop()
            self.progress.configure(mode="determinate")
            self.progress.set(0)
        except Exception:
            pass
        threading.Thread(target=self._repair_worker, daemon=True).start()

    def _repair_worker(self):
        try:
            results = run_system_repair(lambda text: self.post(self._repair_line, text))
        except Exception as exc:
            self.post(self._log, "정밀 복구 실패: %s" % exc, "bad")
            self.post(self._repair_done, [{"label": "정밀 복구", "hint": str(exc),
                                           "code": 1, "ok": False}])
            return
        self.post(self._repair_done, results)

    def _repair_line(self, text):
        """DISM·SFC 출력 한 줄. 진행률은 숫자만 갱신하고, 나머지는 로그에 남긴다."""
        percent = extract_percent(text)
        if percent is not None:
            if percent - self._repair_percent >= REPAIR_PERCENT_STEP or percent >= 100:
                self._repair_percent = percent
                self._set_status_text(self.status_label, "정밀 복구 중… %d%%" % int(percent),
                                      COLORS["accent"])
                try:
                    self.progress.set(max(0.0, min(1.0, percent / 100.0)))
                except Exception:
                    pass
            return
        line = (text or "").strip()
        if not line or line == self._repair_last_line:
            return
        self._repair_last_line = line
        self._log(line[:180], "muted")

    def _repair_done(self, results):
        self._set_busy(False)
        try:
            self.progress.configure(mode="indeterminate")
            self.progress.set(0)
        except Exception:
            pass
        total = len(results) or 1
        ok_count = sum(1 for result in results if result.get("ok"))
        all_ok = bool(results) and ok_count == len(results)
        self.set_card_state("repair", "done")

        items = []
        for result in results:
            items.append({
                "label": result.get("label", "정밀 복구"),
                "value": "복구 완료" if result.get("ok") else "확인 필요 (코드 %s)" % result.get("code"),
                "status": "good" if result.get("ok") else "warn",
                "hint": result.get("hint", ""),
            })

        if all_ok:
            self._log("정밀 복구 완료 (%d/%d 단계). 재부팅하면 복구된 파일이 적용됩니다." %
                      (ok_count, total), "good")
            messagebox.showinfo(
                "정밀 복구 완료",
                "시스템 파일 복구가 완료되었습니다. PC를 재부팅하면 복구된 파일이 적용됩니다.",
                parent=self,
            )
            return

        self._log("정밀 복구에서 %d개 단계가 실패했습니다. (%d/%d 완료)" %
                  (total - ok_count, ok_count, total), "warn")
        note = ("관리자 권한이 없으면 DISM·SFC 가 중간에 멈출 수 있습니다.\n"
                "창 위쪽 '관리자 권한 필요'를 누른 뒤 다시 시도해 주세요.\n"
                "인터넷이 끊겨 있으면 DISM 이 복구 파일을 받지 못해 실패하기도 합니다.")
        self.show_results("윈도우 정밀 복구 결과", items,
                          actions=[("다시 시도", self.run_precision_repair)],
                          note=note, note_color=COLORS["warn"],
                          subtitle="DISM → SFC 순서로 시스템 파일을 점검·복구했습니다.",
                          width=760, height=620)

    # -- 관리자 권한 ---------------------------------------------------------

    def relaunch_as_admin(self):
        if not IS_WINDOWS:
            messagebox.showinfo("안내", "관리자 권한 재실행은 Windows에서만 지원합니다.", parent=self)
            return
        if is_admin():
            messagebox.showinfo("안내", "이미 관리자 권한으로 실행 중입니다.", parent=self)
            return
        if not messagebox.askyesno(
            "관리자 권한으로 다시 실행",
            "서비스 재시작과 보안프로그램 제거에는 관리자 권한이 필요합니다.\n"
            "지금 창을 닫고 관리자 권한으로 다시 열까요?\n\n"
            "(Windows 가 '예'를 한 번 물어봅니다)",
            parent=self,
        ):
            return
        try:
            if is_frozen():
                params = ""
                target = sys.executable
            else:
                target = sys.executable
                params = '"%s"' % os.path.abspath(sys.argv[0])
            shell32 = ctypes.windll.shell32
            shell32.ShellExecuteW.restype = ctypes.c_ssize_t
            result = shell32.ShellExecuteW(None, "runas", target, params, resource_dir(), 1)
            if result is None or int(result) <= 32:
                raise RuntimeError("ShellExecuteW 반환값 %s" % result)
            self.after(600, self.destroy)
        except Exception as exc:
            messagebox.showerror("실행 실패", "관리자 권한으로 다시 열지 못했습니다.\n%s\n\n"
                                 "exe 를 마우스 오른쪽 버튼 → '관리자 권한으로 실행' 해 주세요." % exc,
                                 parent=self)


# ---------------------------------------------------------------------------
# 8. 진입점
# ---------------------------------------------------------------------------

def main():
    if "--version" in sys.argv:
        print("%s %s (customtkinter)" % (APP_NAME, APP_VERSION))
        return 0
    if not TK_AVAILABLE:
        print("tkinter 를 사용할 수 없습니다. Windows용 Python(python.org) 설치본을 사용해 주세요.")
        return 1
    if not CTK_AVAILABLE:
        return guide_missing_customtkinter()
    if IS_WINDOWS:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
    try:
        app = FixSureApp()
        app.mainloop()
    except Exception:
        detail = traceback.format_exc()
        try:
            messagebox.showerror("%s 실행 오류" % APP_NAME, detail[-1500:])
        except Exception:
            print(detail)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
