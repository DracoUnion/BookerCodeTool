# -*- coding: utf-8 -*-

"""ScopeGuard：外部侦察/扫描工具的安全边界。

目标必须位于授权范围内，否则拒绝调用；所有 tool_recon_*/tool_scan_*
在拼 argv 前必须先调用 assert_ok。无法直接 import 的子进程工具
不应绕过此检查。
"""

import ipaddress
import logging
import re
from typing import Set

logger = logging.getLogger(__name__)


class ScopeViolation(Exception):
    """目标超出授权范围。"""


def parse_scope(scope: str) -> Set[str]:
    """把授权范围字符串解析为匹配规则集合。

    支持逗号分隔的：
    - 基域名后缀，如 example.com（匹配 example.com 及其子域）
    - 显式子域，如 www.example.com（精确匹配）
    - CIDR 网段，如 192.168.0.0/16
    - 纯 IP（精确匹配）
    空/None 时回退为空集合（表示“不限制”仅用于本地自测，生产应显式指定）。
    """
    rules: Set[str] = set()
    if not scope:
        return rules
    for part in scope.split(','):
        part = part.strip()
        if not part:
            continue
        rules.add(part.lower())
    return rules


def _host_of_url(value: str) -> str:
    """从 URL/主机中提取 host（去 scheme 与路径）。"""
    v = value.strip()
    if '://' in v:
        v = v.split('://', 1)[1]
    v = v.split('/', 1)[0]
    v = v.split('?', 1)[0]
    v = v.split('#', 1)[0]
    v = v.rsplit(':', 1)[0] if re.match(r'^\[?[0-9a-fA-F:]+\]?:\d+$', v) else v
    return v.lower()


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _match(host: str, rule: str) -> bool:
    """单条规则是否匹配 host。"""
    rule = rule.strip()
    if not rule:
        return False
    # CIDR
    if '/' in rule:
        try:
            net = ipaddress.ip_network(rule, strict=False)
            return _is_ip(host) and ipaddress.ip_address(host) in net
        except ValueError:
            return False
    # 精确 IP
    if _is_ip(rule):
        return host == rule
    # 域名后缀：rule 为 example.com 时匹配 example.com 及 *.example.com
    if rule.startswith('*.'):
        suffix = rule[2:]
        return host == suffix or host.endswith('.' + suffix)
    return host == rule or host.endswith('.' + rule)


class ScopeGuard:
    """授权范围校验器。"""

    def __init__(self, target: str, scope: str):
        self.target = _host_of_url(target)
        self.rules = parse_scope(scope or target)

    def check(self, host_or_url: str) -> bool:
        """host_or_url 是否在授权范围内。"""
        host = _host_of_url(host_or_url)
        if not self.rules:
            # 未指定范围：默认仅允许目标自身
            return host == self.target
        return any(_match(host, r) for r in self.rules)

    def assert_ok(self, value: str):
        """值在范围内则通过，否则抛出 ScopeViolation。"""
        host = _host_of_url(value)
        if not self.check(value):
            raise ScopeViolation(
                f'目标超出授权范围：{value}（授权目标 {self.target}, '
                f'范围 {sorted(self.rules) or "目标自身"}）'
            )
        return host
