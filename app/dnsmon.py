# -*- coding: utf-8 -*-
"""免费增强 4：DNS 域名观测（只读本机 DNS 缓存，不抓包、不发请求）。

现有 netmon 只有 IP:端口。本模块定时执行 `ipconfig /displaydns` 解析本机最近的
DNS 解析缓存（记录名 → IPv4），建立 IP → 域名映射，并匹配 iocs.MALICIOUS_DOMAINS：
命中公开银狐 C2 域名（或其子域）即产生高危告警；同时为网络告警附上域名线索。
局限：只能看到还在 DNS 缓存里的记录；不解析 DoH 加密内容；不作为直接阻断。
"""
from __future__ import annotations

import re
import subprocess
import time

import iocs
import paths

CREATE_NO_WINDOW = 0x08000000
_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def parse_displaydns(text: str) -> tuple[dict[str, list[str]], list[str]]:
    """解析 `ipconfig /displaydns`（中英文）输出，返回 (ip → domains, 域名列表)。"""
    mapping: dict[str, set[str]] = {}
    domains: list[str] = []
    cur_domains: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.replace("：", ":").strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if ("记录名称" in key) or ("record name" in key) or key in ("name", "名称"):
            d = val.rstrip(".").lower()
            if d and re.fullmatch(r"[a-z0-9._\-\u00a1-\uffff]{2,253}", d):
                if d not in domains:
                    domains.append(d)
                cur_domains = [d]
            else:
                cur_domains = []
        elif _IPV4.fullmatch(val):
            for d in cur_domains:
                mapping.setdefault(val, set()).add(d)
    return {ip: sorted(ds) for ip, ds in mapping.items()}, domains


class DnsMonitor:
    def __init__(self, poll_interval: float = 20.0):
        self.poll_interval = poll_interval
        self.ip_domains: dict[str, list[str]] = {}
        self.domains: list[str] = []
        self.matches: list[dict] = []
        self.alerted: set[str] = set()
        self.last_scan = 0.0
        self.last_error = ""
        self.scan_count = 0

    def poll(self) -> list[dict]:
        new_findings = []
        try:
            r = subprocess.run([paths.system_exe("ipconfig.exe"), "/displaydns"], capture_output=True, timeout=8,
                               creationflags=CREATE_NO_WINDOW)
            raw = r.stdout or b""
            text = None
            for enc in ("mbcs", "gbk", "utf-8"):
                try:
                    text = raw.decode(enc)
                    break
                except Exception:
                    continue
            if text is None:
                text = raw.decode("mbcs", "replace")
            mapping, domains = parse_displaydns(text)
            self.ip_domains = mapping
            self.domains = domains[:2000]
            self.scan_count += 1
            bad_domains = [str(x).lower().rstrip(".") for x in getattr(iocs, "MALICIOUS_DOMAINS", []) if x]
            for dom in domains:
                for bad in bad_domains:
                    if dom == bad or dom.endswith("." + bad):
                        key = dom + "|" + bad
                        ips = sorted(ip for ip, ds in mapping.items() if dom in ds)
                        if key not in self.alerted:
                            self.alerted.add(key)
                            f = {
                                "rule_id": "DNS001", "level": "high",
                                "title": "DNS 缓存命中银狐 C2 域名",
                                "evidence": f"域名 {dom} 匹配公开 IOC {bad}；解析到 IP：{', '.join(ips) or '未记录'}",
                                "advice": "本机近期解析过银狐 C2 域名：请检查正在外联的进程，断开可疑程序网络并做全盘/自定义扫描；DNS 缓存可能来自其他程序，请结合进程与网络告警判断",
                                "domain": dom, "bad": bad, "ips": ips,
                            }
                            self.matches.insert(0, f)
                            del self.matches[60:]
                            new_findings.append(f)
            self.last_error = ""
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"[:200]
        self.last_scan = time.time()
        return new_findings

    def lookup(self, ip: str) -> list[str]:
        try:
            return list(self.ip_domains.get(str(ip or ""), []))
        except Exception:
            return []

    def enrich_text(self, ip: str) -> str:
        doms = self.lookup(ip)
        return ("；DNS 域名：" + ", ".join(doms[:4])) if doms else ""

    def status(self) -> dict:
        pairs = []
        for ip, doms in list(self.ip_domains.items())[:80]:
            for d in doms[:2]:
                pairs.append({"ip": ip, "domain": d})
                if len(pairs) >= 40:
                    break
            if len(pairs) >= 40:
                break
        return {
            "last_scan": self.last_scan,
            "last_error": self.last_error,
            "scan_count": self.scan_count,
            "domain_count": len(self.domains),
            "ip_count": len(self.ip_domains),
            "samples": pairs[:20],
            "matches": list(self.matches[:20]),
        }
