import ipaddress
import os
import re
import socket
import ssl
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# ============================================
# 配置
# ============================================

# 每组最终保留数量（总计约 120）
# 广西定制配额：近香港/新加坡/台湾，电信+移动双宽带
GROUP_QUOTA = {
    "SG": 30, "JP": 25, "TW": 20, "HK": 15, "KR": 10,    # 稳定优先：SG/JP 线路稳，HK 中转拥堵降权
    "CT": 25, "CM": 25, "CU": 5,                         # 电信/移动主力，联通兜底
    "CF": 5,                                             # 通用组
}
GROUP_ORDER = ["SG", "JP", "TW", "HK", "KR", "CT", "CM", "CU", "CF"]

MIN_IP_COUNT = 30        # 最终少于这个数判定异常，保留旧 ip.txt
MAX_CANDIDATES = 600     # 参与存活验证的候选上限
VALIDATE_TIMEOUT = 3.0   # 单个 IP 验证超时（秒）
VALIDATE_WORKERS = 60    # 验证并发数
SUBNET_CAP = 2           # 同一 /24 网段每组最多保留个数

# 固定分组的源：(分组, 来源名, URL, 权重)
# 权重越高，该源推荐的 IP 共识分越高
FIXED_SOURCES = [
    # 三网优选（DustinWin/BestCF 聚合 CMLiu/VPS789/CFYes/微测网/V2RaySSR，12 小时更新）
    ("CM", "bestcf", "https://github.com/DustinWin/BestCF/releases/download/bestcf/cmcc-ip.txt", 3),
    ("CU", "bestcf", "https://github.com/DustinWin/BestCF/releases/download/bestcf/cucc-ip.txt", 3),
    ("CT", "bestcf", "https://github.com/DustinWin/BestCF/releases/download/bestcf/ctcc-ip.txt", 3),
    # CMLiu 三网优选（与 BestCF 部分重叠，重叠即加分）
    ("CM", "cmliu", "https://cf.090227.xyz/cmcc", 2),
    ("CU", "cmliu", "https://cf.090227.xyz/cu", 2),
    ("CT", "cmliu", "https://cf.090227.xyz/ct", 2),
    # 通用优选
    ("CF", "bestcf", "https://github.com/DustinWin/BestCF/releases/download/bestcf/bestcf-ip.txt", 3),
    ("CF", "yxip", "https://raw.githubusercontent.com/camel52zhang/yxip/main/ip.txt", 2),
    ("CF", "ipdb", "https://ipdb.api.030101.xyz/?type=bestcf&country=true", 2),
    ("CF", "ymyuuu", "https://raw.githubusercontent.com/ymyuuu/IPDB/main/bestcf.txt", 1),
    ("CF", "cmliu", "https://raw.githubusercontent.com/cmliu/WorkerVless2sub/main/addressesapi.txt", 2),
    ("CF", "uouin", "https://api.uouin.com/cloudflare.html", 1),
    ("CF", "164746", "https://ip.164746.xyz", 1),
    # 半小时更新的三网实测源（free-nodes/bestcf 聚合，2026-12 实测可用）
    ("CF", "wetest", "https://bestcf.tools12345.com/wetest/ipv4.txt", 3),
    ("CF", "uouin2", "https://bestcf.tools12345.com/uouin/all.txt", 3),
    ("CF", "cfyes", "https://bestcf.tools12345.com/cfyes/ipv4.txt", 3),
    # 天诚地区中转源（HK/SG 落地，广西优先）
    ("HK", "tiancheng", "https://bestcf.tools12345.com/tiancheng/hk.txt", 2),
    ("SG", "tiancheng", "https://bestcf.tools12345.com/tiancheng/sg.txt", 2),
]

# 按行标签分地区的源：(来源名, URL, 权重, 每地区候选上限)
REGION_SOURCES = [
    ("zip", "https://zip.cm.edu.kg/all.txt", 2, 90),
    ("github", "https://raw.githubusercontent.com/JiangXi9527/CNJX/refs/heads/main/test-ip.txt", 2, 60),
    ("github", "https://raw.githubusercontent.com/chris202010/yxip/refs/heads/main/city.txt", 2, 60),
]

REGION_KEYS = {
    "JP": ["JP", "Japan", "日本"],
    "SG": ["SG", "Singapore", "新加坡"],
    "KR": ["KR", "Korea", "韩国"],
    "HK": ["HK", "Hong Kong", "香港"],
    "TW": ["TW", "Tai Wang", "台湾", "台北", "TYP", "TP"],
}

# 优选端口优先级（越靠前越优先）
PREFERRED_PORTS = [443, 8443, 2053, 2083, 2087, 2096, 80, 8080, 8880, 2052, 2082, 2086, 2095]

IP_PATTERN = re.compile(r'\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?')

# ============================================
# HTTP 会话
# ============================================

session = requests.Session()
session.headers.update({
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/126.0 Safari/537.36",
})
retries = Retry(total=3, backoff_factor=2, status_forcelist=[429, 500, 502, 503, 504])
adapter = HTTPAdapter(max_retries=retries)
session.mount("https://", adapter)
session.mount("http://", adapter)


def safe_get(url, timeout=(5, 40)):
    try:
        resp = session.get(url, timeout=timeout)
        resp.raise_for_status()
        return resp.text
    except requests.exceptions.RequestException as e:
        print(f"❌ 请求失败: {url} | {e}")
    return None


def parse_ip_port(value):
    ip, _, port = value.partition(":")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4 or not addr.is_global:
        return None
    port_num = int(port) if port else 443
    if not (1 <= port_num <= 65535):
        return None
    return ip, port_num


class Candidate:
    __slots__ = ("ip", "port", "groups", "sources", "score",
                 "alive", "latency_ms", "colo")

    def __init__(self, ip, port):
        self.ip = ip
        self.port = port
        self.groups = set()
        self.sources = set()
        self.score = 0
        self.alive = None      # None=未验证 True/False
        self.latency_ms = None
        self.colo = ""

    @property
    def key(self):
        return f"{self.ip}:{self.port}"

    @property
    def subnet(self):
        return ".".join(self.ip.split(".")[:3])


BLOCKED_IPS = {"162.159.198.1"}  # 聚合站每份文件首行的广告占位 IP

def add_candidate(pool, value, group, source, weight):
    if value.split(":")[0] in BLOCKED_IPS:
        return
    parsed = parse_ip_port(value)
    if not parsed:
        return
    ip, port = parsed
    # 同一 IP 多个端口时，只保留优先级最高的端口
    def port_rank(p):
        return PREFERRED_PORTS.index(p) if p in PREFERRED_PORTS else 99

    existing = [c for c in pool.values() if c.ip == ip]
    for c in existing:
        if port_rank(c.port) <= port_rank(port):
            c.groups.add(group)
            if source not in c.sources:
                c.sources.add(source)
                c.score += weight
            return
        else:
            del pool[c.key]
    cand = pool.get(f"{ip}:{port}")
    if cand is None:
        cand = Candidate(ip, port)
        pool[cand.key] = cand
    cand.groups.add(group)
    if source not in cand.sources:
        cand.sources.add(source)
        cand.score += weight


COLO_REGION = {
    "HKG": "HK",
    "NRT": "JP", "KIX": "JP", "NGO": "JP", "FUK": "JP", "CTS": "JP",
    "SIN": "SG",
    "ICN": "KR", "GMP": "KR", "PUS": "KR",
    "TPE": "TW", "KHH": "TW", "RMQ": "TW",
}

# 运营商推荐非标端口（绕 QoS）：电信 2053 / 联通 8443 / 移动 2096
CARRIER_ALT_PORT = {"CT": 2053, "CU": 8443, "CM": 2096}
ALT_PORT_TOP = 5  # 每运营商组前 N 个 IP 额外输出一个非标端口变体


def load_history():
    """旧 ip.txt 里出现过的 IP 视为经过时间检验，给予稳定性加分。"""
    history = set()
    if os.path.exists("ip.txt"):
        with open("ip.txt", encoding="utf-8") as f:
            for value in IP_PATTERN.findall(f.read()):
                parsed = parse_ip_port(value)
                if parsed:
                    history.add(parsed[0])
    return history


def collect():
    pool = {}

    for group, source, url, weight in FIXED_SOURCES:
        text = safe_get(url)
        if not text:
            continue
        found = IP_PATTERN.findall(text)
        for value in found:
            add_candidate(pool, value, group, source, weight)
        print(f"✅ [{group}] {source}: 抓到 {len(found)} 个")

    for source, url, weight, cap in REGION_SOURCES:
        text = safe_get(url)
        if not text:
            continue
        counts = defaultdict(int)
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            for region, keys in REGION_KEYS.items():
                if counts[region] >= cap:
                    continue
                if any(k.lower() in stripped.lower() for k in keys):
                    for value in IP_PATTERN.findall(stripped):
                        add_candidate(pool, value, region, source, weight)
                        counts[region] += 1
                    break
        print(f"✅ [地区] {source}: " +
              ", ".join(f"{r}={counts[r]}" for r in GROUP_ORDER[:5]))

    history = load_history()
    bonus = 0
    for cand in pool.values():
        if cand.ip in history:
            cand.score += 2
            bonus += 1
    print(f"📦 候选池共 {len(pool)} 个唯一 IP（其中 {bonus} 个是上轮留存的稳定 IP，已加分）")
    return pool


# ============================================
# 存活验证：TLS 握手 + /cdn-cgi/trace
# ============================================

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def validate(cand):
    start = time.time()
    try:
        with socket.create_connection((cand.ip, cand.port), timeout=VALIDATE_TIMEOUT) as sock:
            with SSL_CTX.wrap_socket(sock, server_hostname="www.cloudflare.com") as tls:
                tls.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\n"
                            b"Host: www.cloudflare.com\r\n"
                            b"Connection: close\r\n\r\n")
                data = b""
                while len(data) < 4096:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        text = data.decode("utf-8", "replace")
        if "colo=" in text:
            cand.alive = True
            cand.latency_ms = int((time.time() - start) * 1000)
            m = re.search(r"colo=([A-Z]{3})", text)
            cand.colo = m.group(1) if m else ""
            # 机房实测地区与来源标注不一致时，按实测补进对应地区组
            region = COLO_REGION.get(cand.colo)
            if region:
                cand.groups.add(region)
        else:
            cand.alive = False
    except Exception:
        cand.alive = False
    return cand


def validate_all(pool):
    # 优先验证共识分高的候选
    candidates = sorted(pool.values(), key=lambda c: -c.score)[:MAX_CANDIDATES]
    print(f"🔍 开始存活验证 {len(candidates)} 个候选（并发 {VALIDATE_WORKERS}）...")
    with ThreadPoolExecutor(max_workers=VALIDATE_WORKERS) as ex:
        list(ex.map(validate, candidates))
    alive = [c for c in candidates if c.alive]
    print(f"✅ 验证通过 {len(alive)}/{len(candidates)}")
    # 验证成功率太低说明运行环境网络异常，降级为不淘汰
    if candidates and len(alive) / len(candidates) < 0.3:
        print("⚠️ 验证成功率过低，判定为运行环境网络问题，降级为未验证模式")
        for c in candidates:
            c.alive = None
    return pool


# ============================================
# 排名与输出
# ============================================

def rank_key(cand):
    # 存活优先 > 共识分高 > 延迟低
    alive_rank = 0 if cand.alive else 1
    latency = cand.latency_ms if cand.latency_ms is not None else 99999
    return (alive_rank, -cand.score, latency)


def select(pool):
    selected = []          # (group, cand)
    used = set()
    for group in GROUP_ORDER:
        quota = GROUP_QUOTA[group]
        members = [c for c in pool.values()
                   if group in c.groups and c.key not in used]
        members.sort(key=rank_key)
        subnet_count = defaultdict(int)
        picked = []
        for cand in members:
            if len(picked) >= quota:
                break
            if subnet_count[cand.subnet] >= SUBNET_CAP:
                continue
            picked.append(cand)
            subnet_count[cand.subnet] += 1
            used.add(cand.key)
        # 子网限制导致没凑满时，放宽限制补齐
        if len(picked) < quota:
            for cand in members:
                if len(picked) >= quota:
                    break
                if cand.key not in used:
                    picked.append(cand)
                    used.add(cand.key)
        selected.extend((group, c) for c in picked)
        print(f"🎯 {group}: 选出 {len(picked)} 个")
    return selected


def main():
    pool = collect()
    if len(pool) < MIN_IP_COUNT:
        print(f"❌ 候选池只有 {len(pool)} 个，判定源站异常，保留旧 ip.txt 不覆盖。")
        sys.exit(1)

    validate_all(pool)
    selected = select(pool)

    if len(selected) < MIN_IP_COUNT:
        print(f"❌ 最终只选出 {len(selected)} 个，保留旧 ip.txt 不覆盖。")
        sys.exit(1)

    counters = defaultdict(int)
    lines = []
    current_group = None
    group_rank = defaultdict(int)
    for group, cand in selected:
        if current_group is not None and group != current_group:
            lines.append("")
        current_group = group
        counters[group] += 1
        group_rank[group] += 1
        source_tag = "+".join(sorted(cand.sources))
        if cand.colo:
            source_tag = f"{source_tag}-{cand.colo}"
        lines.append(f"{cand.key}#{group}-{counters[group]}#{source_tag}")
        # 运营商组头部 IP 额外输出非标端口变体，绕开 443 QoS
        alt_port = CARRIER_ALT_PORT.get(group)
        if alt_port and cand.port == 443 and group_rank[group] <= ALT_PORT_TOP:
            counters[group] += 1
            lines.append(f"{cand.ip}:{alt_port}#{group}-{counters[group]}#{source_tag}-alt")

    with open("ip.txt.tmp", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace("ip.txt.tmp", "ip.txt")

    alive_count = sum(1 for _, c in selected if c.alive)
    print(f"\n🏆 共保存 {len(selected)} 个优选 IP（其中验证存活 {alive_count} 个）到 ip.txt")


if __name__ == "__main__":
    main()
