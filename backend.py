"""静态出口管理器独立后端：配置、订阅与事务；特权操作只交给专用服务。"""
import base64
import binascii
import contextlib
import copy
import concurrent.futures
import csv
import datetime
import fcntl
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import NamedTuple, Optional
import urllib.error
import urllib.parse
import urllib.request
import unicodedata
import uuid

# 纯 Python PyYAML 随应用分发（应用包内 pylib/，源码目录 vendor/pylib/），不依赖本机 Ruby 或第三方包。
for _pylib in (Path(__file__).resolve().parent / 'pylib', Path(__file__).resolve().parent / 'vendor/pylib'):
    if _pylib.is_dir():
        sys.path.insert(0, str(_pylib))
        break
import yaml  # noqa: E402

LIBRARY =Path.home() / 'Library/Application Support/StaticExitManager'
DATA = LIBRARY / 'standalone'
VERGE = Path.home() / 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev'
CONTROLLER_PORT = 17897
MIXED_PORT = 17896
EXIT_NAME = '静态IP出口'
RELAY_NAME = '静态IP机场中转'
AUTO_RELAY = '自动选择'
AUTO_PRIMARY_GROUP_BASE = '自动选择:主机场'
AUTO_BACKUP_GROUP_BASE = '自动选择:备用机场'
AUTO_PRIMARY_GROUP_PREFIX = '自动选择:主机场:'
AUTO_BACKUP_GROUP_PREFIX = '自动选择:备用机场:'
AUTO_PROXY_PREFIX = '__auto__:'
AUTO_POOL_LIMIT = 256
AUTO_GROUP_LIMIT = 90
AUTO_RELAY_CAPABILITY = 'auto_relay_select_v1'
NETWORK_RECOVERY_CAPABILITY = 'network_recovery_v1'
TUN_ROUTE_EXCLUDE_CAPABILITY = 'tun_route_exclude_v1'
VPN_GATEWAY_CAPABILITY = 'vpn_gateway_v2'
RELAY_ONLY_TARGETS_CAPABILITY = 'relay_only_targets_v1'
AUTO_RELAY_MANUAL_FASTEST_CAPABILITY = 'auto_relay_manual_fastest_v1'
VPN_GATEWAY_LIMIT = 8
ROUTE_EXCLUDE_FILE = 'route-exclude.conf'
ROUTE_EXCLUDE_MAX_BYTES = 64 * 1024
ROUTE_EXCLUDE_MAX_LINES = 500
ROUTE_EXCLUDE_CUSTOM_LIMIT = 32
ROUTE_EXCLUDE_MIN_PREFIX = 8
ROUTE_EXCLUDE_CONFLICT = '绕过 TUN 配置文件已被其他程序修改，请保留草稿并重新打开编辑窗口后再保存。'
ROUTE_EXCLUDE_OVERSIZE = '绕过 TUN 配置文件超过 64 KiB，请在访达中打开原文件精简后再试。'
BUILTIN_ROUTE_EXCLUDE_ADDRESSES = (
    '10.0.0.0/8',
    '100.64.0.0/10',
    '169.254.0.0/16',
    '172.16.0.0/12',
    '192.168.0.0/16',
)
BUILTIN_ROUTE_EXCLUDE_NETWORKS = tuple(ipaddress.IPv4Network(cidr) for cidr in BUILTIN_ROUTE_EXCLUDE_ADDRESSES)
CGNAT_GATEWAY_NETWORK = ipaddress.IPv4Network('100.64.0.0/10')
RESERVED_ROUTE_EXCLUDE_NETWORKS = tuple(
    ipaddress.IPv4Network(cidr) for cidr in (
        '0.0.0.0/8',
        '127.0.0.0/8',
        '198.18.0.0/16',
        '1.1.1.1/32',
        '1.0.0.1/32',
        '224.0.0.0/4',
        '240.0.0.0/4',
    )
)
ROUTE_EXCLUDE_TOKEN_PATTERN = re.compile(
    r'^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}(?:/(?:0|[1-9][0-9]?))?$'
)
ROUTE_EXCLUDE_TEMPLATE = (
    '# 静态出口管理器 — 自定义绕过 TUN 网段（企业 VPN 共存）\n'
    '# 每行一个 VPN 网关域名、IPv4 地址或 CIDR，支持 # 注释。最多 8 个网关域名和 32 条自定义网段。\n'
    '# 内置私网（10.0.0.0/8、100.64.0.0/10、169.254.0.0/16、172.16.0.0/12、192.168.0.0/16）已默认绕过，无需重复填写。\n'
    '# 若公司内网 VPN 网关解析到 100.64.0.0/10，把对应 IP 或子网显式写在此处即可放行。\n'
    '# 示例：\n'
    '# vpn.example.com # 只填完整网关域名，不带协议、端口或路径\n'
    '# 58.60.63.50/32 # 公司 EasyConnect VPN 网关\n'
)
AUTO_VERSION_KEYS = ('auto_generation', 'network_generation', 'selection_version')
AUTO_PROBE_TIMEOUT_SECONDS = 110.0
SILENT_VERIFY_TIMEOUT_SECONDS = 15.0
BUILTIN_ROUTE_NAMES = frozenset({'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL'})
MAX_SUBSCRIPTION_BYTES = 16 * 1024 * 1024
# 一次测完整个订阅：最多 256 个节点、同时 16 个探测，单节点 5 秒超时（实测可用节点均在 3.5 秒内）。
NODE_DELAY_MAX_NAMES = 256
NODE_DELAY_CONCURRENCY = 16
NODE_DELAY_MAX_MS = 5000
NODE_DELAY_MEASUREMENT_VERSION = 3
NODE_DELAY_METHOD = 'clash-manual-http-cloudflare-unified-5000'
OFFLINE_DELAY_STARTUP_SECONDS = 3.0
VALIDATION_CACHE_VERSION = 1
VALIDATION_CACHE_LIMIT = 16
VALIDATION_CACHE_FILE = 'config-validation-cache.json'
EXIT_LOCATION_CACHE_FILE = 'exit-locations.json'
EXIT_LOCATION_TTL = 7 * 24 * 60 * 60
EXIT_LOCATION_MAX_AGE = 30 * 24 * 60 * 60
EXIT_LOCATION_RETRY_SECONDS = 5 * 60
EXIT_LOCATION_CACHE_LIMIT = 64
# 归属地请求在 TUN 开启时需经中转与静态出口，冷启动常超 5 秒；留足 11.5 秒避免误报暂不可用。
EXIT_LOCATION_REQUEST_SECONDS = 11.5
EXIT_LOCATION_TIMEOUT_SECONDS = 12
BACKUP_KEEP_LIMIT = 30
# 2：改用 ipinfo.io 作为主数据源，丢弃按 ipwho.is 注册地址得到的旧缓存。
EXIT_LOCATION_CACHE_VERSION = 2
# 两个数据源坐标相距不超过此距离时视为同一地点，沿用 ipwho.is 的中文地名。
EXIT_LOCATION_AGREE_KM = 150
EXIT_LOCATION_SOURCES = ('ipinfo.io', 'ipwho.is')
# ipinfo.io 只返回英文地名；常见地区与机房城市给出中文，其余保留英文。
US_STATE_NAMES = {
    'Alabama': '阿拉巴马州', 'Alaska': '阿拉斯加州', 'Arizona': '亚利桑那州', 'Arkansas': '阿肯色州',
    'California': '加利福尼亚州', 'Colorado': '科罗拉多州', 'Connecticut': '康涅狄格州', 'Delaware': '特拉华州',
    'District of Columbia': '哥伦比亚特区', 'Florida': '佛罗里达州', 'Georgia': '佐治亚州', 'Hawaii': '夏威夷州',
    'Idaho': '爱达荷州', 'Illinois': '伊利诺伊州', 'Indiana': '印第安纳州', 'Iowa': '艾奥瓦州', 'Kansas': '堪萨斯州',
    'Kentucky': '肯塔基州', 'Louisiana': '路易斯安那州', 'Maine': '缅因州', 'Maryland': '马里兰州',
    'Massachusetts': '马萨诸塞州', 'Michigan': '密歇根州', 'Minnesota': '明尼苏达州', 'Mississippi': '密西西比州',
    'Missouri': '密苏里州', 'Montana': '蒙大拿州', 'Nebraska': '内布拉斯加州', 'Nevada': '内华达州',
    'New Hampshire': '新罕布什尔州', 'New Jersey': '新泽西州', 'New Mexico': '新墨西哥州', 'New York': '纽约州',
    'North Carolina': '北卡罗来纳州', 'North Dakota': '北达科他州', 'Ohio': '俄亥俄州', 'Oklahoma': '俄克拉何马州',
    'Oregon': '俄勒冈州', 'Pennsylvania': '宾夕法尼亚州', 'Rhode Island': '罗得岛州', 'South Carolina': '南卡罗来纳州',
    'South Dakota': '南达科他州', 'Tennessee': '田纳西州', 'Texas': '得克萨斯州', 'Utah': '犹他州', 'Vermont': '佛蒙特州',
    'Virginia': '弗吉尼亚州', 'Washington': '华盛顿州', 'West Virginia': '西弗吉尼亚州', 'Wisconsin': '威斯康星州',
    'Wyoming': '怀俄明州',
}
CITY_NAMES = {
    'Seattle': '西雅图', 'Portland': '波特兰', 'San Francisco': '旧金山', 'San Jose': '圣何塞',
    'Santa Clara': '圣克拉拉', 'Los Angeles': '洛杉矶', 'San Diego': '圣地亚哥', 'Las Vegas': '拉斯维加斯',
    'Phoenix': '凤凰城', 'Denver': '丹佛', 'Salt Lake City': '盐湖城', 'Dallas': '达拉斯', 'Houston': '休斯敦',
    'Chicago': '芝加哥', 'Kansas City': '堪萨斯城', 'Atlanta': '亚特兰大', 'Miami': '迈阿密', 'Ashburn': '阿什本',
    'Washington': '华盛顿', 'New York City': '纽约', 'Newark': '纽瓦克', 'Secaucus': '锡考克斯', 'Buffalo': '布法罗',
    'Boston': '波士顿', 'Philadelphia': '费城', 'Tokyo': '东京', 'Osaka': '大阪', 'Seoul': '首尔', 'Singapore': '新加坡',
    'Hong Kong': '香港', 'Taipei': '台北', 'London': '伦敦', 'Frankfurt am Main': '法兰克福', 'Frankfurt': '法兰克福',
    'Amsterdam': '阿姆斯特丹', 'Paris': '巴黎', 'Sydney': '悉尼', 'Toronto': '多伦多', 'Vancouver': '温哥华',
}
RULES = [
    'DOMAIN,localhost,DIRECT', 'DOMAIN-SUFFIX,local,DIRECT', 'DOMAIN-SUFFIX,lan,DIRECT',
    'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve', 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve', 'IP-CIDR6,::1/128,DIRECT,no-resolve',
    'IP-CIDR6,fc00::/7,DIRECT,no-resolve', 'IP-CIDR6,fe80::/10,DIRECT,no-resolve',
    'GEOSITE,cn,DIRECT', 'GEOIP,CN,DIRECT', 'IP-CIDR6,::/0,REJECT,no-resolve',
    'NETWORK,UDP,REJECT', 'MATCH,' + EXIT_NAME,
]
# 未选择静态 IP 时，国外 TCP 直接以中转节点为出口；其余规则（含拒绝国外 UDP）不变。
RELAY_ONLY_RULES = RULES[:-1] + ['MATCH,' + RELAY_NAME]
# 国内也走静态 IP：只保留本机与局域网直连；静态出口不支持 UDP，公网 UDP（含国内与 WebRTC STUN）一律拒绝。
GLOBAL_STATIC_RULES = RULES[:11] + RULES[-3:]
# 直连白名单插在局域网规则之后、其余规则之前：三种模式下都优先直连，TCP 与 UDP 均放行。
WHITELIST_INDEX = 11
WHITELIST_LIMIT = 500
RELAY_ONLY_TARGET_LIMIT = 128
RELAY_ONLY_TEXT_LIMIT = 64 * 1024
RELAY_ONLY_DOMAIN_GUARD = 'DOMAIN-WILDCARD,?*,' + EXIT_NAME
IPV4_LITERAL_PATTERN = re.compile(r'[0-9.]+')
DOMESTIC_DOH = 'https://223.5.5.5/dns-query#DIRECT'
# 应用按 .app 路径前缀匹配，含其全部子进程；路径不得含逗号（规则分隔符）与控制字符。
APP_PATH_PATTERN = re.compile(r'^(?:/[^/\x00-\x1f\x7f,]+)+\.app$')
REGEX_SPECIAL = frozenset('\\.+*?()|[]{}^$')
# 通配符域名：* 匹配任意字符（可跨越点号），? 匹配单个字符；最后一个通配符之后须是至少两段的固定域名。
WILDCARD_PATTERN = re.compile(r'^[a-z0-9.*?-]{1,253}$')
DOMAIN_PATTERN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def ensure_private_data_dir(directory):
    """仅对本应用私有数据目录及其子目录校正 0700 权限，避免改写 Chrome 等外部目录权限。

    :param directory: 待创建或校正的父目录路径。
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_relative_to(DATA):
        os.chmod(directory, 0o700)


def write_bytes_atomic(path, payload, *, create_only=False, before_replace=None):
    """以 0600 权限原子写入原始字节，避免部分写入破坏配置。

    :param path: Path 或字符串形式的目标文件路径。
    :param payload: 待写入的 bytes 原文。
    :param create_only: 为真时只创建新文件，目标已存在则抛出 FileExistsError。
    :param before_replace: 可选的无参校验函数，在临时文件写完后、替换目标前执行。
    :return: 无。
    """
    path = Path(path)
    ensure_private_data_dir(path.parent)
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())

        # 用同目录硬链接发布完整文件，避免覆盖编辑器在此期间创建的配置。
        if create_only:
            os.link(temporary, path)
            return

        if before_replace is not None:
            before_replace()

        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write(path, value):
    write_bytes_atomic(path, value.encode('utf-8'))


def put_json(path, value):
    write(path, json.dumps(value, ensure_ascii=False, indent=2))


def read_json(path, default):
    path = Path(path)
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else copy.deepcopy(default)


def public_location_ip(value):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('归属地查询需要有效的公网 IP 地址。')
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError('归属地查询需要有效的公网 IP 地址。') from None
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError('归属地查询仅支持公网 IP 地址。')
    return str(address)


def empty_exit_location(address):
    return {'ip': address, 'status': 'unavailable', 'country': '', 'country_code': '',
            'region': '', 'city': '', 'source': '', 'fetched_at': ''}


def location_fields(value, address):
    if not isinstance(value, dict) or public_location_ip(value.get('ip')) != address:
        raise ValueError('归属地响应 IP 不匹配。')
    result = {}
    for name in ('country', 'country_code', 'region', 'city'):
        field = value.get(name, '')
        if (not isinstance(field, str) or len(field) > 100 or
                any(unicodedata.category(character).startswith('C') for character in field)):
            raise ValueError('归属地响应字段无效。')
        result[name] = field.strip()
    if result['country_code'] and not re.fullmatch('[A-Z]{2}', result['country_code']):
        raise ValueError('归属地国家代码无效。')
    if not any(result[name] for name in ('country', 'region', 'city')):
        raise ValueError('归属地响应没有地点。')
    return result


def location_request(url):
    """向固定 HTTPS 归属地接口发起有界查询，不携带本机代理凭据。

    :param url: 仅含已校验公网 IP 的固定 HTTPS 查询地址。
    :return: 解析后的 JSON 字典对象。
    """
    # 不跟随跳转；curl 超时略短于 subprocess 超时，便于由 curl 自行收尾。
    limit = str(EXIT_LOCATION_REQUEST_SECONDS)
    response = subprocess.run(
        ['/usr/bin/curl', '-q', '--silent', '--show-error', '--fail',
         '--proxy', '', '--noproxy', '*', '--proto', '=https',
         '--connect-timeout', limit, '--max-time', limit, '--max-filesize', '16384', url],
        capture_output=True, timeout=EXIT_LOCATION_TIMEOUT_SECONDS)
    if response.returncode or len(response.stdout) > 16384:
        raise ValueError('归属地查询暂不可用。')

    value = json.loads(response.stdout)
    if not isinstance(value, dict):
        raise ValueError('归属地查询暂不可用。')

    return value


def location_coordinates(latitude, longitude):
    try:
        if isinstance(latitude, bool) or isinstance(longitude, bool):
            return None
        point = (float(latitude), float(longitude))
    except (TypeError, ValueError):
        return None
    return point if -90 <= point[0] <= 90 and -180 <= point[1] <= 180 else None


def distance_km(first, second):
    lat1, lon1, lat2, lon2 = map(math.radians, (*first, *second))
    value = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 6371 * 2 * math.asin(min(1.0, math.sqrt(value)))


def fetch_ipinfo_location(address):
    # ipinfo.io 结合网络测量定位机房；ipwho.is 等常按 IP 段注册地址定位，托管 IP 易偏到注册公司所在城市。
    value = location_request('https://ipinfo.io/' + urllib.parse.quote(address, safe='') + '/json')
    if value.get('bogon') or not isinstance(value.get('loc', ''), str):
        raise ValueError('归属地查询暂不可用。')
    fields = location_fields({'ip': value.get('ip'), 'country': '', 'country_code': value.get('country', ''),
                              'region': value.get('region', ''), 'city': value.get('city', '')}, address)
    latitude, _, longitude = value.get('loc', '').partition(',')
    return fields, location_coordinates(latitude, longitude)


def fetch_ipwho_location(address):
    value = location_request('https://ipwho.is/' + urllib.parse.quote(address, safe='') +
                             '?lang=zh-CN&fields=success,ip,country,country_code,region,city,latitude,longitude')
    if value.get('success') is not True:
        raise ValueError('归属地查询暂不可用。')
    return location_fields(value, address), location_coordinates(value.get('latitude'), value.get('longitude'))


def fetch_exit_location(address):
    """以 ipinfo.io 的位置为准；与 ipwho.is 位置一致时采用其中文地名，ipinfo.io 不可用时退回 ipwho.is。"""
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        primary_job = pool.submit(fetch_ipinfo_location, address)
        fallback_job = pool.submit(fetch_ipwho_location, address)
        results = []
        for job in (primary_job, fallback_job):
            try:
                results.append(job.result())
            except (OSError, ValueError, TypeError, subprocess.SubprocessError):
                results.append(None)
    primary, fallback = results
    if primary is None and fallback is None:
        raise ValueError('归属地查询暂不可用。')
    if primary is None:
        fields, source = fallback[0], 'ipwho.is'
    else:
        fields, point = primary
        source = 'ipinfo.io'
        same_place = (fallback is not None and point and fallback[1] and
                      fallback[0]['country_code'] == fields['country_code'] and
                      distance_km(point, fallback[1]) <= EXIT_LOCATION_AGREE_KM)
        if same_place:
            fields = fallback[0]
        else:
            country = fallback[0]['country'] if fallback and fallback[0]['country_code'] == fields['country_code'] else ''
            region = US_STATE_NAMES.get(fields['region'], fields['region']) if fields['country_code'] == 'US' else fields['region']
            fields = {**fields, 'country': country, 'region': region, 'city': CITY_NAMES.get(fields['city'], fields['city'])}
    return {**empty_exit_location(address), **fields, 'source': source, 'status': 'ok', 'fetched_at': now()}


def read_exit_locations():
    try:
        path = DATA / EXIT_LOCATION_CACHE_FILE
        if path.stat().st_size > 128 * 1024:
            return {}
        value = read_json(path, {})
        entries = value.get('entries', {})
        if value.get('version') != EXIT_LOCATION_CACHE_VERSION or not isinstance(entries, dict) or len(entries) > EXIT_LOCATION_CACHE_LIMIT:
            return {}
        return entries
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def cached_exit_location(entry, address, timestamp):
    result = empty_exit_location(address)
    if not isinstance(entry, dict):
        return result
    try:
        location = entry['location']
        fields = location_fields(location, address)
        fetched = datetime.datetime.fromisoformat(location['fetched_at'])
        if fetched.tzinfo is None:
            return result
        age = timestamp - fetched.timestamp()
        if 0 <= age <= EXIT_LOCATION_MAX_AGE:
            result.update(fields)
            result.update(status='ok' if age <= EXIT_LOCATION_TTL else 'stale',
                          fetched_at=fetched.isoformat(),
                          source=location.get('source') if location.get('source') in EXIT_LOCATION_SOURCES else '')
    except (KeyError, ValueError, TypeError, OverflowError):
        pass
    return result


def _query_exit_location(address):
    """在独立地理缓存锁下读取或刷新公网 IP 归属地，不占用连接操作锁。

    :param address: 已校验的公网 IP 字符串。
    :return: 归属地字典。
    """
    timestamp = time.time()
    entries = read_exit_locations()
    cached = cached_exit_location(entries.get(address), address, timestamp)
    try:
        DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(DATA / 'exit-location.lock', os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(descriptor, 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return cached
            entries = read_exit_locations()
            entry = entries.get(address, {})
            cached = cached_exit_location(entry, address, timestamp)
            attempted = entry.get('attempted_at', 0) if isinstance(entry, dict) else 0
            recent_failure = (type(attempted) in (int, float) and
                              0 <= timestamp - attempted < EXIT_LOCATION_RETRY_SECONDS)
            if cached['status'] == 'ok' or recent_failure:
                return cached
            try:
                cached = fetch_exit_location(address)
            except (OSError, ValueError, TypeError, subprocess.SubprocessError):
                pass
            timestamp = time.time()
            entries[address] = {'location': cached, 'attempted_at': timestamp}
            # 仅保留可验证的地点字段；不复制缓存中的任意附加内容。
            cleaned = {}
            for key, record in entries.items():
                try:
                    if public_location_ip(key) != key or not isinstance(record, dict):
                        continue
                    attempted = record.get('attempted_at', 0)
                    if type(attempted) not in (int, float) or not 0 <= timestamp - attempted <= EXIT_LOCATION_MAX_AGE:
                        continue
                    cleaned[key] = {'location': cached_exit_location(record, key, timestamp),
                                    'attempted_at': attempted}
                except ValueError:
                    continue
            cleaned = dict(sorted(cleaned.items(), key=lambda item: item[1]['attempted_at'])[-EXIT_LOCATION_CACHE_LIMIT:])
            try:
                put_json(DATA / EXIT_LOCATION_CACHE_FILE, {'version': EXIT_LOCATION_CACHE_VERSION, 'entries': cleaned})
            except OSError:
                pass
            return cached
    except OSError:
        return cached


def exit_location(value):
    """查询公网出口 IP 归属地；若命中当前活动出口且开启了自动跟随语言，顺带完成非阻塞语言对齐。

    :param value: 待查询的公网 IP。
    :return: 包含 location 及可选最新 browser_language_* 摘要的字典。
    """
    address = public_location_ip(value)
    cached = _query_exit_location(address)
    reply = {'location': cached}

    # 释放 exit-location.lock 后再有界尝试 operation.lock，避免反向锁嵌套死锁。
    if cached.get('status') in ('ok', 'stale') and cached.get('country_code'):
        with _bounded_exclusive_lock(LIBRARY / 'operation.lock', timeout_seconds=1.0) as acquired:
            if acquired:
                preferences = settings()
                if (preferences.get('last_verified_ip') == address
                        and preferences.get('browser_language')
                        and normalized_browser_language_mode(preferences) == 'auto'
                        and service_status().get('running')):
                    _reconcile_auto_language_in_preferences(
                        preferences,
                        address,
                        country_code=cached['country_code'],
                    )
                    reply.update(browser_language_summary(preferences, running=True))

    return reply


EXIT_TIMEZONE_FILE = 'exit-timezones.json'


def valid_timezone(value):
    # 只接受本机时区数据库中存在的 IANA 名称；网络服务会再次独立校验。
    return (isinstance(value, str) and re.fullmatch(r'[A-Za-z_]+(/[A-Za-z0-9_+\-]+){1,2}', value) is not None
            and (Path('/usr/share/zoneinfo') / value).is_file())


def exit_timezone(address):
    """出口 IP 的 IANA 时区；成功结果按 IP 缓存 7 天，只向 ipwho.is 发送已实测的公网 IP。"""
    address = public_location_ip(address)
    path = DATA / EXIT_TIMEZONE_FILE
    entries = read_json(path, {})
    entries = entries if isinstance(entries, dict) else {}
    entry = entries.get(address)
    if (isinstance(entry, dict) and valid_timezone(entry.get('timezone'))
            and type(entry.get('fetched_at')) in (int, float) and 0 <= time.time() - entry['fetched_at'] <= EXIT_LOCATION_TTL):
        return entry['timezone']
    url = 'https://ipwho.is/' + urllib.parse.quote(address, safe='') + '?fields=success,ip,timezone'
    try:
        # 复用归属地查询的 HTTPS 限制与冷启动超时，避免 TUN 刚接管时 5.5 秒误超时。
        value = location_request(url)
    except (OSError, ValueError, subprocess.SubprocessError):
        value = {}

    timezone = (value.get('timezone') or {}).get('id') if value.get('success') is True and value.get('ip') == address else None
    if not valid_timezone(timezone):
        raise RuntimeError('无法查询出口 IP 的时区，请稍后重试。')
    cleaned = {key: item for key, item in entries.items() if isinstance(item, dict)}
    cleaned[address] = {'timezone': timezone, 'fetched_at': time.time()}
    put_json(path, dict(list(cleaned.items())[-EXIT_LOCATION_CACHE_LIMIT:]))
    return timezone


def follow_exit_timezone(address, verified=None):
    """按出口 IP 设置时区，返回时区名和失败提示。

    :param address: 已验证的出口 IP。
    :param verified: 自动模式下该 IP 对应的版本字段，手动模式为空。
    :return: 成功时为时区名和空提示，失败时为空时区名和错误提示。
    """
    try:
        timezone = exit_timezone(address)
        # 服务在设置时区前检查版本，避免查询过程中换网后沿用旧出口。
        if verified is None:
            service('set_timezone', timezone=timezone)
        else:
            service('set_timezone', timezone=timezone, verified=verified)

        return timezone, ''
    except (RuntimeError, ValueError, OSError) as error:
        return '', '时区未能跟随出口：' + str(error)


def set_sync_timezone(enabled, address=''):
    """保存时区跟随开关，返回应用状态和操作提示。

    :param enabled: 是否启用时区跟随。
    :param address: 手动模式下界面当前显示的出口 IP。
    :return: 最新服务状态和时区操作提示。
    """
    preferences = settings()
    preferences['sync_timezone'] = bool(enabled)
    preferences.pop('timezone_sync_pending_ip', None)
    put_json(DATA / 'settings.json', preferences)
    live_state = known_service_status()
    if not live_state.get('running'):
        return {**status(), 'message': '已开启：连接后系统时区将跟随出口。' if enabled else '已关闭时区跟随。'}
    if not enabled:
        service('restore_timezone')
        return {**status(), 'message': '已恢复原系统时区，刷新网页即可生效。'}

    active_cfg = read_json(DATA / 'active.json', None)
    auto_mode = bool(live_state.get('auto_relay')) or is_auto_config(active_cfg)
    relay_only = is_relay_only_config(active_cfg)
    verified = None
    if auto_mode:
        # IP 和三个版本字段必须来自同一次验证，不能把界面上次显示的 IP 配给新线路。
        verified = saved_auto_version(preferences)
        if not auto_exit_matches(live_state, verified, relay_only):
            preferences['sync_timezone'] = False
            put_json(DATA / 'settings.json', preferences)
            raise RuntimeError('当前中转线路已变化或尚未确认，请先重新检测出口，再同步系统时区。')

    if auto_mode or not address:
        address = preferences.get('last_verified_ip', '')

    timezone, warning = follow_exit_timezone(address, verified)
    if warning:
        preferences['sync_timezone'] = False
        put_json(DATA / 'settings.json', preferences)
        raise RuntimeError(warning)
    return {**status(), 'message': '系统时区已设为出口时区 ' + timezone + '，刷新网页即可生效。'}


CHROME_ROOT = Path.home() / 'Library/Application Support/Google/Chrome'
CHROME_APP_RESOURCES = Path('/Applications/Google Chrome.app/Contents/Resources')
CHROME_PREFS_PLIST = Path.home() / 'Library/Preferences/com.google.Chrome.plist'
DEFAULT_CHROME_PREFS_PLIST = CHROME_PREFS_PLIST
GLOBAL_PREFS_PLIST = Path.home() / 'Library/Preferences/.GlobalPreferences.plist'
CHROME_PROCESS = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
CHROME_LANGUAGE_BACKUP = 'chrome-language-backup.json'
CHROME_LANGUAGE_LOCK = 'chrome-language.lock'
_RECENT_CHROME_APPLE_WRITE = None

CHROME_LOCALE_SPECS = {
    'en-US': {'label': 'English (US)', 'apple': 'en-US', 'prefs': 'en-US,en', 'lproj': 'en'},
    'en-GB': {'label': 'English (UK)', 'apple': 'en-GB', 'prefs': 'en-GB,en', 'lproj': 'en_GB'},
    'ja-JP': {'label': '日本語', 'apple': 'ja-JP', 'prefs': 'ja-JP,ja', 'lproj': 'ja'},
    'ko-KR': {'label': '한국어', 'apple': 'ko-KR', 'prefs': 'ko-KR,ko', 'lproj': 'ko'},
    'zh-TW': {'label': '繁體中文 (台灣)', 'apple': 'zh-TW', 'prefs': 'zh-TW,zh', 'lproj': 'zh_TW'},
    'zh-HK': {'label': '繁體中文 (香港)', 'apple': 'zh-HK', 'prefs': 'zh-HK,zh-TW,zh,en', 'lproj': 'zh_TW'},
    'zh-CN': {'label': '简体中文', 'apple': 'zh-CN', 'prefs': 'zh-CN,zh', 'lproj': 'zh_CN'},
    'de-DE': {'label': 'Deutsch', 'apple': 'de-DE', 'prefs': 'de-DE,de', 'lproj': 'de'},
    'fr-FR': {'label': 'Français', 'apple': 'fr-FR', 'prefs': 'fr-FR,fr', 'lproj': 'fr'},
    'es-ES': {'label': 'Español', 'apple': 'es-ES', 'prefs': 'es-ES,es', 'lproj': 'es'},
    'es-419': {'label': 'Español (Latinoamérica)', 'apple': 'es-419', 'prefs': 'es-419,es', 'lproj': 'es_419'},
    'pt-BR': {'label': 'Português (Brasil)', 'apple': 'pt-BR', 'prefs': 'pt-BR,pt', 'lproj': 'pt_BR'},
    'pt-PT': {'label': 'Português (Portugal)', 'apple': 'pt-PT', 'prefs': 'pt-PT,pt', 'lproj': 'pt_PT'},
    'it-IT': {'label': 'Italiano', 'apple': 'it-IT', 'prefs': 'it-IT,it', 'lproj': 'it'},
    'nl-NL': {'label': 'Nederlands', 'apple': 'nl-NL', 'prefs': 'nl-NL,nl', 'lproj': 'nl'},
    'ru-RU': {'label': 'Русский', 'apple': 'ru-RU', 'prefs': 'ru-RU,ru', 'lproj': 'ru'},
    'th-TH': {'label': 'ไทย', 'apple': 'th-TH', 'prefs': 'th-TH,th', 'lproj': 'th'},
    'vi-VN': {'label': 'Tiếng Việt', 'apple': 'vi-VN', 'prefs': 'vi-VN,vi', 'lproj': 'vi'},
    'id-ID': {'label': 'Bahasa Indonesia', 'apple': 'id-ID', 'prefs': 'id-ID,id', 'lproj': 'id'},
    'tr-TR': {'label': 'Türkçe', 'apple': 'tr-TR', 'prefs': 'tr-TR,tr', 'lproj': 'tr'},
}

COUNTRY_CHROME_LOCALE_MAP = {
    'US': 'en-US', 'CA': 'en-US', 'PH': 'en-US', 'IN': 'en-US',
    'GB': 'en-GB', 'IE': 'en-GB', 'AU': 'en-GB', 'NZ': 'en-GB', 'SG': 'en-GB', 'MY': 'en-GB',
    'JP': 'ja-JP', 'KR': 'ko-KR', 'TW': 'zh-TW', 'HK': 'zh-HK', 'MO': 'zh-HK', 'CN': 'zh-CN',
    'TH': 'th-TH', 'VN': 'vi-VN', 'ID': 'id-ID',
    'DE': 'de-DE', 'AT': 'de-DE', 'CH': 'de-DE',
    'FR': 'fr-FR', 'BE': 'fr-FR', 'LU': 'fr-FR',
    'NL': 'nl-NL', 'IT': 'it-IT', 'ES': 'es-ES',
    'MX': 'es-419', 'AR': 'es-419', 'CL': 'es-419', 'CO': 'es-419', 'PE': 'es-419',
    'BR': 'pt-BR', 'PT': 'pt-PT', 'RU': 'ru-RU', 'TR': 'tr-TR',
}

SINGLE_REGION_CHROME_LOCALES = {
    'ja': 'ja-JP', 'ko': 'ko-KR', 'de': 'de-DE', 'fr': 'fr-FR', 'it': 'it-IT',
    'nl': 'nl-NL', 'ru': 'ru-RU', 'th': 'th-TH', 'vi': 'vi-VN', 'id': 'id-ID', 'tr': 'tr-TR',
}


def resolve_country_chrome_locale(country_code):
    """将两位大写国家代码映射为内置 Chrome 语言代码与保守回退标记。

    :param country_code: 归属地接口返回的两位 ISO 国家代码。
    :return: (目标语言码, 是否触发了 RTL/未收录国家 en-US 回退)；无有效国家码时返回 ('', False)。
    """
    if not isinstance(country_code, str) or not re.fullmatch(r'[A-Z]{2}', country_code):
        return '', False

    mapped = COUNTRY_CHROME_LOCALE_MAP.get(country_code)
    if mapped:
        return mapped, False

    # RTL 语种及未收录小语种在自动模式下回退 en-US，避免浏览器界面镜像翻转或不可读。
    return 'en-US', True


def chrome_installed():
    """判断本机是否存在 Google Chrome 应用包或用户配置目录。

    :return: 已安装或已初始化配置目录时为真。
    """
    return CHROME_ROOT.is_dir() or CHROME_APP_RESOURCES.is_dir()


def chrome_pids():
    """查询正在运行的 Chrome 主进程 PID 列表（不含 Helper 子进程）。

    :return: 进程 PID 整数列表。
    """
    found = subprocess.run(['/usr/bin/pgrep', '-x', 'Google Chrome'], capture_output=True, text=True)
    return [int(pid) for pid in found.stdout.split()]


def chrome_offline_ready():
    """检查 Chrome 是否已完全退出且释放 SingletonLock。

    :return: 无主进程且不存在 SingletonLock（含崩溃残留悬空软链）时为真。
    """
    # SingletonLock 是指向 hostname-pid 的符号链接，进程异常退出后 Path.exists() 为假但软链仍在，需用 lexists 拦截。
    return not chrome_pids() and not os.path.lexists(CHROME_ROOT / 'SingletonLock')


def quit_chrome():
    """正常退出 Chrome 并等待进程结束，让其先刷盘保存会话与偏好。

    :return: 调用前 Chrome 是否正在运行。
    """
    pids = chrome_pids()
    if not pids:
        return False

    subprocess.run(['/usr/bin/osascript', '-e', 'quit app id "com.google.Chrome"'], capture_output=True, timeout=20)
    deadline = time.monotonic() + 20
    while chrome_pids() and time.monotonic() < deadline:
        time.sleep(0.3)

    if chrome_pids():
        # 未授权自动化时 AppleScript 退出无效；SIGTERM 同样触发 Chrome 正常关闭并刷盘。
        for pid in chrome_pids():
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 20
        while chrome_pids() and time.monotonic() < deadline:
            time.sleep(0.3)

    if chrome_pids():
        raise RuntimeError('Chrome 未能退出，请手动按 ⌘Q 退出后重试。')

    return True


def chrome_profiles():
    """列出所有需同步语言的 Chrome Profile Preferences 文件路径（排除 System Profile）。

    :return: 按路径排序的 Preferences Path 列表。
    """
    return [path for path in sorted(CHROME_ROOT.glob('*/Preferences')) if path.parent.name != 'System Profile']


def _extract_apple_languages(payload):
    """从已解析的 plist 对象中提取非空 AppleLanguages 字符串列表。

    :param payload: plistlib.loads 解析返回的对象。
    :return: 非空语言字符串列表；无该键或格式无效时返回 None。
    """
    if not isinstance(payload, dict):
        return None

    values = payload.get('AppleLanguages')
    if not isinstance(values, list):
        return None

    cleaned = [item.strip() for item in values if isinstance(item, str) and item.strip()]
    return cleaned or None


def _read_file_bytes_or_none(path):
    """读取文件原始字节；文件不存在或不可读时返回 None。

    :param path: 目标文件路径。
    :return: 文件字节内容或 None。
    """
    try:
        return path.read_bytes()
    except OSError:
        return None


def _read_plist_languages(path):
    """只读解析本地 plist 中的 AppleLanguages 字符串列表，不派生 defaults 子进程。

    :param path: 目标 plist 文件路径。
    :return: 非空语言字符串列表；文件不存在、无该键或格式无效时返回 None。
    """
    raw = _read_file_bytes_or_none(path)
    if not raw:
        return None

    try:
        payload = plistlib.loads(raw)
    except (ValueError, plistlib.InvalidFileException):
        return None

    return _extract_apple_languages(payload)


def _read_chrome_apple_languages():
    """读取 com.google.Chrome 域当前生效的 AppleLanguages，兼容 cfprefsd 延迟刷盘。

    :return: 非空语言字符串列表；未单独配置时返回 None。
    """
    cached = _RECENT_CHROME_APPLE_WRITE
    if cached is not None:
        cached_path, cached_disk_bytes, cached_values = cached
        if cached_path == CHROME_PREFS_PLIST and _read_file_bytes_or_none(CHROME_PREFS_PLIST) == cached_disk_bytes:
            return list(cached_values) if cached_values else None

    # 真实运行路径经 defaults export 读取 cfprefsd 内存态，避免刚写入或系统设置刚改动时读到磁盘旧 plist。
    if CHROME_PREFS_PLIST == DEFAULT_CHROME_PREFS_PLIST:
        try:
            exported = subprocess.run(
                ['/usr/bin/defaults', 'export', 'com.google.Chrome', '-'],
                capture_output=True,
                timeout=2,
            )
        except (OSError, subprocess.SubprocessError):
            exported = None

        if exported is not None and exported.returncode == 0 and exported.stdout:
            raw_out = exported.stdout.encode('utf-8') if isinstance(exported.stdout, str) else exported.stdout
            try:
                return _extract_apple_languages(plistlib.loads(raw_out))
            except (ValueError, plistlib.InvalidFileException):
                pass

    return _read_plist_languages(CHROME_PREFS_PLIST)


def _write_chrome_apple_languages(values):
    """通过 defaults 写入或清除 com.google.Chrome 域的 AppleLanguages，并记录同进程缓存快照。

    :param values: 非空语言字符串列表时写入该数组；为空或 None 时删除该域下的 AppleLanguages 键。
    """
    global _RECENT_CHROME_APPLE_WRITE
    cleaned = [item for item in (values or []) if isinstance(item, str) and item]
    if cleaned:
        result = subprocess.run(
            ['/usr/bin/defaults', 'write', 'com.google.Chrome', 'AppleLanguages', '-array', *cleaned],
            capture_output=True,
        )
        if result.returncode != 0:
            raise RuntimeError('写入 Chrome 界面语言失败。')
        _RECENT_CHROME_APPLE_WRITE = (
            CHROME_PREFS_PLIST,
            _read_file_bytes_or_none(CHROME_PREFS_PLIST),
            cleaned,
        )
        return

    subprocess.run(['/usr/bin/defaults', 'delete', 'com.google.Chrome', 'AppleLanguages'], capture_output=True)
    _RECENT_CHROME_APPLE_WRITE = (CHROME_PREFS_PLIST, _read_file_bytes_or_none(CHROME_PREFS_PLIST), None)


def _expected_chrome_ui_locale(expected):
    """计算目标语言在当前 Chrome 应用包资源下应写入的 AppleLanguages 语言码。

    :param expected: CHROME_LOCALE_SPECS 中的目标语言代码。
    :return: 应用包缺失对应 .lproj 时回退 'en-US'，否则返回目标语言自身的 apple 代码。
    """
    spec = CHROME_LOCALE_SPECS.get(expected)
    if not spec:
        return expected

    if CHROME_APP_RESOURCES.is_dir() and not (CHROME_APP_RESOURCES / (spec['lproj'] + '.lproj')).is_dir():
        return 'en-US'

    return spec['apple']


def _load_or_init_chrome_backup(backup_path, capture_if_new):
    """读取并升级 v1/v2 语言备份，或在首次接管前采集原始 AppleLanguages 快照。

    :param backup_path: 备份 JSON 路径。
    :param capture_if_new: 备份不存在时是否初始化新备份字典。
    :return: 规范化后的 v2 备份字典；不存在且无需初始化时返回 None。
    """
    if backup_path.exists():
        raw = read_json(backup_path, {})
        if not isinstance(raw, dict):
            raw = {}

        if raw.get('version') == 2 and isinstance(raw.get('profiles'), dict):
            apple = raw.get('apple_languages')
            if not isinstance(apple, dict):
                apple = {'present': False, 'values': []}
            return {'version': 2, 'apple_languages': apple, 'profiles': raw['profiles']}

        # 旧版 v1 备份顶层直接存各 Profile，且当时已将 AppleLanguages 改写为 en-US，不能把当前 plist 误采为用户原值。
        upgraded = {}
        for key, saved in raw.items():
            if not isinstance(saved, dict):
                continue
            if 'intl' not in saved and 'account_intl' not in saved:
                saved = {'intl': saved}
            upgraded[key] = saved
        return {'version': 2, 'apple_languages': {'present': False, 'values': []}, 'profiles': upgraded}

    if not capture_if_new:
        return None

    original_apple = _read_chrome_apple_languages()
    apple_record = (
        {'present': True, 'values': original_apple}
        if original_apple
        else {'present': False, 'values': []}
    )
    return {'version': 2, 'apple_languages': apple_record, 'profiles': {}}


def _atomic_write_chrome_preferences(path, preferences, mode):
    """在原目录通过临时文件 + fsync + os.replace 原子替换 Chrome Preferences。

    :param path: 目标 Preferences 文件路径。
    :param preferences: 待序列化的完整字典。
    :param mode: 需保留的原文件权限位。
    """
    content = json.dumps(preferences, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    fd, tmp_name = tempfile.mkstemp(prefix='.Preferences.tmp.', dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def apply_chrome_language_target(target):
    """在离线前提下一次性原子同写各 Chrome Profile 语言与 macOS AppleLanguages，或按首次备份还原。

    :param target: CHROME_LOCALE_SPECS 中的语言码，或 'restore'。
    """
    if target != 'restore' and target not in CHROME_LOCALE_SPECS:
        raise ValueError('不支持的 Chrome 语言代码。')

    backup_path = DATA / CHROME_LANGUAGE_BACKUP
    names = ('selected_languages', 'accept_languages')

    if target == 'restore':
        backup = _load_or_init_chrome_backup(backup_path, capture_if_new=False)
        if not isinstance(backup, dict):
            return

        saved_profiles = backup.get('profiles', {})
        for path in chrome_profiles():
            saved = saved_profiles.get(path.parent.name)
            if not isinstance(saved, dict):
                continue
            try:
                preferences = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, ValueError):
                continue
            if not isinstance(preferences, dict):
                continue

            account = preferences.get('account_values')
            scopes = {'intl': preferences.setdefault('intl', {})}
            if isinstance(account, dict) and isinstance(account.get('intl'), dict):
                scopes['account_intl'] = account['intl']

            for scope, intl in scopes.items():
                if scope in saved and isinstance(saved[scope], dict):
                    for name in names:
                        intl.pop(name, None)
                    intl.update(saved[scope])

            mode = path.stat().st_mode & 0o777
            _atomic_write_chrome_preferences(path, preferences, mode)

        apple = backup.get('apple_languages') or {}
        _write_chrome_apple_languages(apple.get('values') if apple.get('present') else None)
        backup_path.unlink(missing_ok=True)
        return

    spec = CHROME_LOCALE_SPECS[target]
    backup = _load_or_init_chrome_backup(backup_path, capture_if_new=True)
    put_json(backup_path, backup)
    saved_profiles = backup['profiles']

    for path in chrome_profiles():
        try:
            preferences = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        if not isinstance(preferences, dict):
            continue

        key = path.parent.name
        account = preferences.get('account_values')
        scopes = {'intl': preferences.setdefault('intl', {})}
        if isinstance(account, dict) and isinstance(account.get('intl'), dict):
            scopes['account_intl'] = account['intl']

        # 仅在首次触碰某 Profile 或旧备份缺失对应作用域时记录原始快照，连续切换多国语言不覆盖首次备份。
        profile_backup = saved_profiles.get(key)
        if not isinstance(profile_backup, dict):
            profile_backup = {}
        changed_backup = key not in saved_profiles
        for scope, intl in scopes.items():
            if scope not in profile_backup:
                profile_backup[scope] = {name: intl[name] for name in names if name in intl}
                changed_backup = True
        if changed_backup:
            saved_profiles[key] = profile_backup
            put_json(backup_path, backup)

        for intl in scopes.values():
            intl['selected_languages'] = spec['prefs']
            intl['accept_languages'] = spec['prefs']

        mode = path.stat().st_mode & 0o777
        _atomic_write_chrome_preferences(path, preferences, mode)

    _write_chrome_apple_languages([_expected_chrome_ui_locale(target)])


def _normalize_chrome_locale_tag(raw_value):
    """提取首个语言标签并归一化为标准比较形式（保留裸 en/es 以供默认主地区折叠判定）。

    :param raw_value: AppleLanguages 首项或逗号分隔的 selected_languages 字符串。
    :return: 归一化后的语言码（如 'en-US'、'zh-CN'、'en'）；空输入返回 ''。
    """
    if not isinstance(raw_value, str):
        return ''

    token = raw_value.split(',')[0].split(';')[0].strip().replace('_', '-').lower()
    if not token:
        return ''

    if token in SINGLE_REGION_CHROME_LOCALES:
        return SINGLE_REGION_CHROME_LOCALES[token]

    base = token.split('-')[0]
    if base in SINGLE_REGION_CHROME_LOCALES:
        return SINGLE_REGION_CHROME_LOCALES[base]

    if token.startswith('zh-hans') or token in ('zh-cn', 'zh-sg', 'zh'):
        return 'zh-CN'

    if token.startswith('zh-hant-hk') or token.startswith('zh-hant-mo') or token in ('zh-hk', 'zh-mo'):
        return 'zh-HK'

    if token.startswith('zh-hant') or token == 'zh-tw':
        return 'zh-TW'

    if token == 'pt-br':
        return 'pt-BR'

    if token in ('pt-pt', 'pt'):
        return 'pt-PT'

    if token in ('es-419', 'es-mx', 'es-ar', 'es-cl', 'es-co', 'es-pe'):
        return 'es-419'

    if token == 'es-es':
        return 'es-ES'

    if token == 'es':
        return 'es'

    if token == 'en-us':
        return 'en-US'

    if token in ('en-gb', 'en-au', 'en-nz', 'en-ie', 'en-sg'):
        return 'en-GB'

    if token == 'en':
        return 'en'

    for code in CHROME_LOCALE_SPECS:
        if code.lower() == token:
            return code

    return token


def _profile_primary_web_locale(payload):
    """从单个 Chrome Profile Preferences 字典中读取当前生效的网页首选语言字符串。

    :param payload: 已解析的 Preferences JSON 对象。
    :return: 非空白语言字符串；不存在时返回 ''。
    """
    if not isinstance(payload, dict):
        return ''

    account_intl = ((payload.get('account_values') or {}).get('intl')
                    if isinstance(payload.get('account_values'), dict) else None)
    intl = payload.get('intl') if isinstance(payload.get('intl'), dict) else {}
    for source in (account_intl, intl):
        if not isinstance(source, dict):
            continue
        for key in ('selected_languages', 'accept_languages'):
            raw = source.get(key)
            if isinstance(raw, str) and raw.strip():
                return raw

    return ''


def _detected_primary_web_locale():
    """只读读取主 Profile（优先 Default）当前生效的首选网页语言首项。

    :return: 原始首项语言字符串；无可读配置时返回 ''。
    """
    candidates = []
    default_pref = CHROME_ROOT / 'Default/Preferences'
    if default_pref.is_file():
        candidates.append(default_pref)
    for path in chrome_profiles():
        if path != default_pref:
            candidates.append(path)

    for path in candidates:
        try:
            payload = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue

        raw = _profile_primary_web_locale(payload)
        if raw:
            return raw

    return ''


def _chrome_locale_matches_expected(expected, ui_norm, web_norm, has_profiles):
    """判断检测到的 UI 语言与网页语言是否与已应用目标语言等价（兼容默认主地区折叠与 .lproj 回退）。

    :param expected: 已应用的目标语言代码（如 'en-US'、'ja-JP'）。
    :param ui_norm: 归一化后的 AppleLanguages 首项。
    :param web_norm: 归一化后的 Preferences 首项。
    :param has_profiles: 本机是否存在可读 Chrome Profile。
    :return: 等价未偏移时为真。
    """
    default_folded = {'en-US': ('en-US', 'en'), 'es-ES': ('es-ES', 'es')}
    expected_ui = _expected_chrome_ui_locale(expected)
    accepted_ui = set(default_folded.get(expected, (expected,))) | set(default_folded.get(expected_ui, (expected_ui,)))
    accepted_web = default_folded.get(expected, (expected,))

    ui_ok = (not ui_norm) or (ui_norm in accepted_ui)
    if not has_profiles:
        return ui_ok

    web_ok = (web_norm in accepted_web) if web_norm else (bool(ui_norm) and ui_ok)
    return ui_ok and web_ok


def _concrete_chrome_locale(norm_tag, ui_hint=''):
    """将可能被折叠的裸 en/es 还原为具体地区代码，供界面展示当前 Chrome 语言。

    :param norm_tag: 归一化后的语言标签。
    :param ui_hint: 可选的归一化 UI 语言标签，用于区分 en-US/en-GB 与 es-ES/es-419。
    :return: 具体语言代码；输入为空时返回 ''。
    """
    if norm_tag == 'en':
        return ui_hint if ui_hint in ('en-US', 'en-GB') else 'en-US'

    if norm_tag == 'es':
        return ui_hint if ui_hint in ('es-ES', 'es-419') else 'es-ES'

    return norm_tag


def _resolve_live_chrome_locale(ui_norm, web_norm, expected, profiles_exist):
    """综合 UI 与网页首选语言计算当前 Chrome 展示语言；仅 UI 发生外部偏移时优先展示偏移后的 UI 语言。

    :param ui_norm: 归一化后的 AppleLanguages 首项。
    :param web_norm: 归一化后的 Preferences 首项。
    :param expected: 已应用的目标语言代码。
    :param profiles_exist: 是否存在可读 Chrome Profile。
    :return: 当前实际语言代码。
    """
    if expected in CHROME_LOCALE_SPECS and ui_norm:
        ui_matches = _chrome_locale_matches_expected(expected, ui_norm, '', False)
        web_matches = (not profiles_exist) or (
            bool(web_norm) and _chrome_locale_matches_expected(expected, '', web_norm, True)
        )
        if not ui_matches and web_matches:
            return _concrete_chrome_locale(ui_norm)

    if web_norm:
        return _concrete_chrome_locale(web_norm, ui_norm)

    return _concrete_chrome_locale(ui_norm)


def inspect_chrome_language(preferences):
    """只读检测本机 Chrome 安装/运行态、当前实际生效语言及是否相对已应用目标发生外部偏移。

    :param preferences: 当前 settings.json 字典。
    :return: 包含 chrome_installed、chrome_running、browser_language_live、browser_language_drifted 的字典。
    """
    installed = chrome_installed()
    running = bool(chrome_pids())
    ui_list = _read_chrome_apple_languages() or _read_plist_languages(GLOBAL_PREFS_PLIST) or []
    ui_norm = _normalize_chrome_locale_tag(ui_list[0]) if ui_list else ''
    profiles_exist = bool(chrome_profiles())
    web_norm = _normalize_chrome_locale_tag(_detected_primary_web_locale()) if profiles_exist else ''

    enabled = bool(preferences.get('browser_language'))
    pending = str(preferences.get('browser_language_pending') or '')
    applied = str(preferences.get('browser_language_applied') or '')
    live = _resolve_live_chrome_locale(ui_norm, web_norm, applied if (enabled and not pending) else '', profiles_exist)

    drifted = False
    if installed and enabled and not pending and applied in CHROME_LOCALE_SPECS:
        drifted = not _chrome_locale_matches_expected(applied, ui_norm, web_norm, profiles_exist)

    return {
        'chrome_installed': installed,
        'chrome_running': running,
        'browser_language_live': live,
        'browser_language_drifted': drifted,
    }


@contextlib.contextmanager
def _bounded_exclusive_lock(path, timeout_seconds):
    """在指定超时内轮询获取文件排他锁，超时返回 False 而不抛异常。

    :param path: 锁文件 Path。
    :param timeout_seconds: 最长等待秒数。
    :return: 生成布尔值表示是否成功持锁。
    """
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    handle = os.fdopen(descriptor, 'a')
    acquired = False
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    try:
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
        yield acquired
    finally:
        if acquired:
            try:
                fcntl.flock(handle, fcntl.LOCK_UN)
            except OSError:
                pass
        handle.close()


@contextlib.contextmanager
def _chrome_language_lock():
    """串行化 Chrome 语言备份与 Preferences 读写的专用本地排他锁。"""
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(DATA / CHROME_LANGUAGE_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(descriptor, 'a') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def normalized_browser_language_mode(preferences):
    """读取规范化后的 Chrome 语言模式，兼容无该字段的旧版固定英文配置。

    :param preferences: settings.json 字典。
    :return: 'auto' 或 CHROME_LOCALE_SPECS 中的语言码。
    """
    raw_mode = preferences.get('browser_language_mode')
    if isinstance(raw_mode, str) and (raw_mode == 'auto' or raw_mode in CHROME_LOCALE_SPECS):
        return raw_mode

    # 旧版仅保存 browser_language=True 时固定为 en-US，升级后保持 en-US 不突变为其他语种。
    if preferences.get('browser_language'):
        return 'en-US'

    return 'auto'


def _effective_browser_language_applied(preferences, mode):
    """解析最近一次已写入 Chrome 的语言代码，兼容旧版仅有备份文件的存量状态。

    :param preferences: settings.json 字典。
    :param mode: 规范化后的语言模式。
    :return: 已应用语言码；未接管或尚未落盘时返回 ''。
    """
    applied = str(preferences.get('browser_language_applied') or '')
    if applied in CHROME_LOCALE_SPECS:
        return applied

    if (preferences.get('browser_language')
            and 'browser_language_mode' not in preferences
            and mode == 'en-US'
            and (DATA / CHROME_LANGUAGE_BACKUP).exists()):
        return 'en-US'

    return ''


def browser_language_summary(preferences=None, running=None):
    """汇总前端展示所需的 11 个 Chrome 语言状态与同步检测字段。

    :param preferences: 可选的当前设置字典；为空时从磁盘读取。
    :param running: 可选的已知网络服务运行态；未连接时自动模式不沿用旧出口国家作为当前目标。
    :return: 包含开关、模式、目标、已应用、待生效、实际语言及偏移标记的字典。
    """
    prefs = settings() if preferences is None else preferences
    enabled = bool(prefs.get('browser_language'))
    mode = normalized_browser_language_mode(prefs)
    applied = _effective_browser_language_applied(prefs, mode)

    raw_pending = str(prefs.get('browser_language_pending') or '')
    pending = raw_pending if (raw_pending == 'restore' or raw_pending in CHROME_LOCALE_SPECS) else ''

    raw_country = str(prefs.get('browser_language_country_code') or '')
    country_code = raw_country if re.fullmatch(r'[A-Z]{2}', raw_country) else ''

    target = ''
    fallback = False
    if enabled and mode == 'auto':
        is_running = bool(service_status().get('running')) if running is None else bool(running)
        if not is_running:
            country_code = ''
        else:
            target, fallback = resolve_country_chrome_locale(country_code)
    elif enabled:
        target = mode

    # 仅在当前存在明确可同步的目标语言时检测偏移，避免未连接或归属地未知时出现无法执行的「重新同步」。
    inspected = inspect_chrome_language({
        **prefs,
        'browser_language': enabled,
        'browser_language_applied': target if enabled else '',
        'browser_language_pending': pending,
    })

    return {
        'browser_language': enabled,
        'browser_language_mode': mode,
        'browser_language_target': target,
        'browser_language_applied': applied,
        'browser_language_pending': pending,
        'browser_language_live': inspected['browser_language_live'],
        'browser_language_drifted': inspected['browser_language_drifted'],
        'browser_language_fallback': fallback,
        'browser_language_country_code': country_code,
        'chrome_installed': inspected['chrome_installed'],
        'chrome_running': inspected['chrome_running'],
    }


def _all_chrome_profiles_match_target(target):
    """检查当前生效的 AppleLanguages 与全部非系统 Profile 是否均已等价于目标语言。

    :param target: CHROME_LOCALE_SPECS 中的语言码。
    :return: UI 与全部可读 Profile 均已匹配目标语言时为真。
    """
    ui_list = _read_chrome_apple_languages() or _read_plist_languages(GLOBAL_PREFS_PLIST) or []
    ui_norm = _normalize_chrome_locale_tag(ui_list[0]) if ui_list else ''
    profile_paths = chrome_profiles()
    if not ui_norm and not profile_paths:
        return False

    if not _chrome_locale_matches_expected(target, ui_norm, '', False):
        return False

    for path in profile_paths:
        try:
            payload = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return False

        raw = _profile_primary_web_locale(payload)
        if not raw or not _chrome_locale_matches_expected(target, '', _normalize_chrome_locale_tag(raw), True):
            return False

    return True


def _apply_or_queue_chrome_target(preferences, target, restart_now=False, fail_on_stale_lock=False):
    """按 Chrome 当前运行态执行离线直写、登记 pending 或手动退出重开落盘。

    :param preferences: 待更新并写盘的 settings.json 字典（调用方须已持有 operation.lock）。
    :param target: 目标语言码或 'restore'。
    :param restart_now: 用户是否已二次确认立即退出并重开 Chrome。
    :param fail_on_stale_lock: 非重启立即同步模式下，若无 Chrome 进程但存在残留锁是否显式报错。
    :return: 'already' | 'applied' | 'queued' | 'restarted'。
    """
    mode = normalized_browser_language_mode(preferences)
    applied = _effective_browser_language_applied(preferences, mode)

    if target == 'restore':
        has_backup = (DATA / CHROME_LANGUAGE_BACKUP).exists()
        if not has_backup:
            preferences['browser_language_pending'] = ''
            preferences['browser_language_applied'] = ''
            put_json(DATA / 'settings.json', preferences)
            return 'already'

    if target in CHROME_LOCALE_SPECS and not restart_now:
        if applied == target:
            check = inspect_chrome_language({
                **preferences,
                'browser_language': True,
                'browser_language_applied': target,
                'browser_language_pending': '',
            })
            if not check['browser_language_drifted']:
                preferences['browser_language_applied'] = target
                preferences['browser_language_pending'] = ''
                put_json(DATA / 'settings.json', preferences)
                return 'already'

        if (not applied
                and not (DATA / CHROME_LANGUAGE_BACKUP).exists()
                and not chrome_offline_ready()
                and _all_chrome_profiles_match_target(target)):
            # 首次开启且运行中的 Chrome 本身已是目标语言，不产生自我矛盾的重启提示，也不创建空备份。
            preferences['browser_language_pending'] = ''
            put_json(DATA / 'settings.json', preferences)
            return 'already'

    if restart_now:
        # 退出前先持久化 pending：若退出超时或 SingletonLock 残留，待生效目标不会丢失。
        preferences['browser_language_pending'] = target
        put_json(DATA / 'settings.json', preferences)

        was_running = quit_chrome()
        deadline = time.monotonic() + 5.0
        while not chrome_offline_ready() and time.monotonic() < deadline:
            time.sleep(0.2)

        with _chrome_language_lock():
            if not chrome_offline_ready():
                raise RuntimeError('Chrome 锁文件尚未释放，请手动打开并正常退出一次 Chrome 后再试。')
            apply_chrome_language_target(target)

        preferences['browser_language_applied'] = '' if target == 'restore' else target
        preferences['browser_language_pending'] = ''
        put_json(DATA / 'settings.json', preferences)
        if was_running:
            subprocess.run(['/usr/bin/open', '-a', 'Google Chrome', '--args', '--restore-last-session'], capture_output=True)
            return 'restarted'
        return 'applied'

    with _chrome_language_lock():
        if chrome_offline_ready():
            apply_chrome_language_target(target)
            preferences['browser_language_applied'] = '' if target == 'restore' else target
            preferences['browser_language_pending'] = ''
            put_json(DATA / 'settings.json', preferences)
            return 'applied'

        if fail_on_stale_lock and not chrome_pids() and os.path.lexists(CHROME_ROOT / 'SingletonLock'):
            preferences['browser_language_pending'] = target
            put_json(DATA / 'settings.json', preferences)
            raise RuntimeError('Chrome 锁文件尚未释放，请手动打开并正常退出一次 Chrome 后再试。')

    preferences['browser_language_pending'] = target
    put_json(DATA / 'settings.json', preferences)
    return 'queued'


def _cached_country_code_for_ip(address):
    """纯本地读取指定公网 IP 的归属地国家代码，零网络请求。

    :param address: 公网 IP 字符串。
    :return: 两位大写国家代码；未缓存或无效时返回 ''。
    """
    if not isinstance(address, str) or not address.strip():
        return ''

    try:
        normalized = public_location_ip(address)
    except ValueError:
        return ''

    cached = cached_exit_location(read_exit_locations().get(normalized), normalized, time.time())
    if cached.get('status') in ('ok', 'stale') and cached.get('country_code'):
        return cached['country_code']

    return ''


def _reconcile_auto_language_in_preferences(preferences, address, country_code=''):
    """在已持有 operation.lock 的前提下，按实测出口 IP 的国家代码自动对齐 Chrome 语言。

    :param preferences: 当前 settings.json 字典。
    :param address: 最新已验证的公网出口 IP。
    :param country_code: 可选已知国家代码；为空时仅查本地归属地缓存。
    :return: 是否发生了设置更新或语言落盘。
    """
    if not preferences.get('browser_language') or normalized_browser_language_mode(preferences) != 'auto':
        return False

    if not chrome_installed():
        return False

    code = country_code if (isinstance(country_code, str) and re.fullmatch(r'[A-Z]{2}', country_code)) else ''
    if not code:
        code = _cached_country_code_for_ip(address)

    if not code:
        # 切到尚未确认归属地的新出口时同步作废上一出口遗留的待生效语言，避免归属地解析前关闭 Chrome 误写旧国家语言。
        changed = False
        if preferences.get('browser_language_country_code'):
            preferences['browser_language_country_code'] = ''
            changed = True
        if preferences.get('browser_language_pending') in CHROME_LOCALE_SPECS:
            preferences['browser_language_pending'] = ''
            changed = True
        if changed:
            put_json(DATA / 'settings.json', preferences)
        return changed

    preferences['browser_language_country_code'] = code
    preferences['browser_language_mode'] = 'auto'
    target, _ = resolve_country_chrome_locale(code)
    if not target:
        put_json(DATA / 'settings.json', preferences)
        return True

    _apply_or_queue_chrome_target(preferences, target, restart_now=False)
    return True


def reconcile_auto_browser_language_on_verified_ip(address, country_code=''):
    """供连接、订阅更新、重检与恢复事务在已持 operation.lock 时触发自动跟随对齐。

    :param address: 最新实测出口 IP。
    :param country_code: 可选已知国家代码；缺省仅读本地归属地缓存。
    :return: 是否更新了语言状态。
    """
    if not address:
        return False

    preferences = settings()
    return _reconcile_auto_language_in_preferences(preferences, address, country_code=country_code)


def set_browser_language(enabled, mode=None, restart_now=False, fail_on_stale_lock=False):
    """更新 Chrome 语言开关与模式，按运行态离线直写、登记待重启生效或立即退出重开。

    :param enabled: 是否开启 Chrome 语言接管。
    :param mode: 'auto' 或内置语言代码；None 时沿用当前已保存模式。
    :param restart_now: 为真时正常退出并重开 Chrome 以立即应用。
    :param fail_on_stale_lock: 非重启立即同步模式下遇到无进程残留锁是否显式抛错。
    :return: 最新应用状态与操作提示文案。
    """
    preferences = settings()
    chosen_mode = normalized_browser_language_mode(preferences) if mode is None else str(mode).strip()
    if chosen_mode != 'auto' and chosen_mode not in CHROME_LOCALE_SPECS:
        raise ValueError('不支持的 Chrome 语言选项。')

    if not chrome_installed():
        raise RuntimeError('未找到 Google Chrome，请先安装并打开一次。')

    # 改写 mode 前先把旧版 v1 隐式已应用的 en-US 固化下来，防止后续切换再撤回时丢失基线。
    prior_mode = normalized_browser_language_mode(preferences)
    prior_applied = _effective_browser_language_applied(preferences, prior_mode)
    if prior_applied and not preferences.get('browser_language_applied'):
        preferences['browser_language_applied'] = prior_applied

    preferences['browser_language'] = bool(enabled)
    preferences['browser_language_mode'] = chosen_mode

    if not enabled:
        outcome = _apply_or_queue_chrome_target(
            preferences,
            'restore',
            restart_now=bool(restart_now),
            fail_on_stale_lock=bool(fail_on_stale_lock),
        )
        messages = {
            'already': 'Chrome 语言已是原设置。',
            'applied': 'Chrome 语言已恢复原设置，下次打开 Chrome 时生效。',
            'restarted': 'Chrome 语言已恢复原设置，已重新打开并恢复标签页。',
            'queued': '已记录还原请求，下次关闭重开 Chrome 后恢复原设置。',
        }
        return {**status(), 'message': messages[outcome]}

    if chosen_mode == 'auto':
        live_state = service_status()
        verified_ip = preferences.get('last_verified_ip', '') if live_state.get('running') else ''
        code = _cached_country_code_for_ip(verified_ip)
        if not code and verified_ip:
            fetched = _query_exit_location(verified_ip)
            if fetched.get('status') in ('ok', 'stale') and fetched.get('country_code'):
                code = fetched['country_code']

        if not code:
            preferences['browser_language_country_code'] = ''
            preferences['browser_language_pending'] = ''
            put_json(DATA / 'settings.json', preferences)
            return {**status(), 'message': '已设为跟随出口 IP，连接并确认出口地点后将自动匹配 Chrome 语言。'}

        preferences['browser_language_country_code'] = code
        target, _ = resolve_country_chrome_locale(code)
    else:
        target = chosen_mode

    outcome = _apply_or_queue_chrome_target(
        preferences,
        target,
        restart_now=bool(restart_now),
        fail_on_stale_lock=bool(fail_on_stale_lock),
    )
    label = CHROME_LOCALE_SPECS[target]['label']
    messages = {
        'already': f'Chrome 语言已是 {label} ({target})。',
        'applied': f'Chrome 语言已设为 {label} ({target})，下次打开 Chrome 时生效。',
        'restarted': f'Chrome 语言已设为 {label} ({target})，已重新打开并恢复标签页。',
        'queued': f'Chrome 语言将在下次关闭重开后切换为 {label} ({target})。',
    }
    return {**status(), 'message': messages[outcome]}


def flush_browser_language():
    """在已持有 operation.lock 的前提下，若 Chrome 已离线且存在 pending 则静默完成原子落盘。

    :return: flushed 为真时附带完整最新 status()，否则仅返回 {'flushed': False}。
    """
    preferences = settings()
    pending = str(preferences.get('browser_language_pending') or '')
    if not pending or (pending != 'restore' and pending not in CHROME_LOCALE_SPECS):
        return {'flushed': False}

    with _chrome_language_lock():
        if not chrome_offline_ready():
            return {'flushed': False}
        apply_chrome_language_target(pending)

    preferences['browser_language_applied'] = '' if pending == 'restore' else pending
    preferences['browser_language_pending'] = ''
    put_json(DATA / 'settings.json', preferences)
    return {**status(), 'flushed': True}


def flush_browser_language_with_bounded_lock():
    """供 Chrome 退出事件后台调用：最多等待 3 秒获取 operation.lock，繁忙时放弃不报错。

    :return: flush_browser_language 结果字典。
    """
    with _bounded_exclusive_lock(LIBRARY / 'operation.lock', timeout_seconds=3.0) as acquired:
        if not acquired:
            return {'flushed': False, 'reason': 'busy'}
        return flush_browser_language()


def executable():
    if len(sys.argv) < 2:
        raise RuntimeError('无法定位应用程序，请从静态出口管理器打开。')
    return sys.argv[1]


def resources():
    return Path(executable()).resolve().parent.parent / 'Resources'


def run(args, stdin=None, timeout=30):
    try:
        result = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError('操作超时，请检查网络或服务状态。') from None
    if result.returncode:
        # 外部错误可能携带订阅地址、账号或配置内容，不能原样回显。
        raise RuntimeError('本机组件执行失败（' + Path(args[0]).name + '，状态 ' + str(result.returncode) + '）。')
    return result.stdout


def node_delay_service_timeout(names):
    rounds = -(-len(names or []) // NODE_DELAY_CONCURRENCY)
    return 5 + max(1, rounds) * 6


class GatewayRejected(RuntimeError):
    """网关预检被拒绝，或服务已在内部恢复原连接，无需再次应用配置。"""


def service(op, config=None, path=None, names=None, timezone=None, verified=None, generation=None,
            gateway_private_cidrs=None):
    """经应用的 XPC 客户端执行指定操作，返回服务响应字典。

    :param op: 服务操作名。
    :param config: 启动或重载的配置。
    :param path: 内核只读接口路径。
    :param names: 手动测速节点名列表。
    :param timezone: 需要设置的时区名。
    :param verified: 时区跟随使用的出口验证结果。
    :param generation: 恢复服务端网关快照时指定的原配置代次。
    :param gateway_private_cidrs: 用户显式放行用于网关解析的 100.64.0.0/10 网段列表。
    :return: 通过服务响应校验的结果字典。
    """
    request = {'op': op}
    if generation is not None:
        request['generation'] = generation

    if gateway_private_cidrs:
        request['gateway_private_cidrs'] = list(gateway_private_cidrs)

    if timezone is not None:
        request['timezone'] = timezone
        if verified is not None:
            # 只传版本字段，时区设置无需接收公网 IP 和验证详情。
            request.update({key: verified[key] for key in AUTO_VERSION_KEYS})

    if config is not None:
        request['config'] = config
    if path is not None:
        request['path'] = path
    if names is not None:
        request['names'] = names

    if op in ('start', 'apply', 'refresh_gateways', 'restore_runtime', 'stop'):
        timeout = 60
    elif op == 'node_delays':
        timeout = node_delay_service_timeout(names)
    else:
        timeout = 35 if op in ('set_timezone', 'restore_timezone') else 8

    result = json.loads(run([executable(), '--service'], json.dumps(request, ensure_ascii=False), timeout=timeout))
    if result.get('gateway_rejected'):
        raise GatewayRejected(result['error'])

    if not result.get('ok'):
        raise RuntimeError(result.get('error') or '独立代理服务不可用，请先在应用中安装并授权服务。')
    return result


def service_status():
    try:
        state = service('status')
        state.setdefault('state_known', True)
        if not state['state_known']:
            state['service_error'] = '无法确认已安装服务的运行状态，请重新连接或安装匹配的服务版本。'
        return state
    except (RuntimeError, OSError, ValueError):
        return {'running': False, 'tun': False, 'mixed_port': MIXED_PORT, 'state_known': False,
                'service_error': '独立代理服务尚不可用，请在应用中安装并授权；代理库仍可离线管理。'}


def known_service_status(allow_stopped_error=False):
    state = service_status()
    stopped_with_old_error = allow_stopped_error and state.get('running') is False
    if state.get('state_known') is False or (state.get('service_error') and not stopped_with_old_error):
        raise RuntimeError('暂时无法确认独立服务是否运行，请恢复服务连接后重试；未修改网络配置。')
    return state


def auto_relay_status():
    """读取服务内存中的自动选点只读摘要，不触发路由检查或全量代理查询。"""
    return service('auto_relay_status')


def saved_auto_version(preferences):
    """从设置字典读取出口对应的自动版本。

    :param preferences: 当前用户设置。
    :return: 配置、网络及选点版本字段，旧设置缺少的字段为 None。
    """
    return {key: preferences.get('verified_' + key) for key in AUTO_VERSION_KEYS}


def auto_exit_matches(state, verified, relay_only):
    """判断当前自动线路是否仍能沿用本次出口实测结果。

    :param state: 服务最新的选点摘要。
    :param verified: 出口验证时的配置、网络及选点版本。
    :param relay_only: 为真时实际出口还取决于当前中转节点。
    :return: 当前线路健康且出口对应的版本一致时为真。
    """
    # 网络代次从 0 开始，旧记录缺少这个字段时不能当作第 0 代。
    return (state.get('auto_relay_state') in ('ready', 'degraded')
            and bool(state.get('auto_generation'))
            and state['auto_generation'] == verified.get('auto_generation')
            and state.get('network_generation') is not None
            and state['network_generation'] == verified.get('network_generation')
            and (not relay_only or state.get('selection_version') == verified.get('selection_version')))


def notify_recheck_auto_relay():
    """通知服务复测当前活动节点或解除不可用退避；通知失败不掩盖原有检测错误。"""
    try:
        service('recheck_auto_relay')
    except (RuntimeError, OSError, ValueError):
        pass


def service_supports_network_recovery(state):
    """判断服务状态是否声明网络切换自动恢复能力。

    :param state: 服务返回的状态或摘要字典。
    :return: 声明 network_recovery_v1 时为真。
    """
    capabilities = state.get('capabilities')
    return isinstance(capabilities, list) and NETWORK_RECOVERY_CAPABILITY in capabilities


def service_supports_manual_fastest_reselect(state):
    """判断服务状态是否声明手动重检最低延迟寻优能力。

    :param state: 服务返回的状态或摘要字典。
    :return: 声明 auto_relay_manual_fastest_v1 时为真。
    """
    capabilities = state.get('capabilities')
    return isinstance(capabilities, list) and AUTO_RELAY_MANUAL_FASTEST_CAPABILITY in capabilities


def service_link_ready(state, auto_mode):
    """判断服务链路与自动选点状态是否均已就绪。

    :param state: 服务返回的状态或摘要字典。
    :param auto_mode: 当前是否处于自动选择中转模式。
    :return: 运行中、链路为 ready 且 TUN 健康，且自动模式处于 ready 或 degraded 时为真。
    """
    return (bool(state.get('running'))
            and state.get('link_state') == 'ready'
            and bool(state.get('tun_healthy'))
            and (not auto_mode or state.get('auto_relay_state') in ('ready', 'degraded')))


def ensure_auto_relay_supported(state):
    """基于同一份服务状态核对自动选点能力，区分未安装、状态未知与旧服务版本。"""
    if state.get('service_status') == 'notRegistered':
        raise RuntimeError('请先安装本版本的网络服务，再启动连接。')

    if state.get('state_known') is False:
        raise RuntimeError('暂时无法确认独立服务是否运行，请恢复服务连接后重试；未修改网络配置。')

    capabilities = state.get('capabilities')
    if not isinstance(capabilities, list) or AUTO_RELAY_CAPABILITY not in capabilities:
        raise RuntimeError('当前已安装的网络服务版本不支持自动选择最快中转节点，请重新安装配套版本的网络服务。')


def service_supports_route_exclude(state):
    """判断服务状态是否声明 TUN 路由排除能力。

    :param state: 服务返回的状态或摘要字典。
    :return: 声明 tun_route_exclude_v1 时为真。
    """
    capabilities = state.get('capabilities')
    return isinstance(capabilities, list) and TUN_ROUTE_EXCLUDE_CAPABILITY in capabilities


def ensure_route_exclude_supported(state):
    """基于服务状态核对 TUN 路由排除能力，阻止旧版特权服务静默忽略自定义排除项。

    :param state: 服务返回的状态字典。
    """
    if state.get('service_status') == 'notRegistered':
        raise RuntimeError('请先安装本版本的网络服务，再启用绕过 TUN 网段。')

    if state.get('state_known') is False:
        raise RuntimeError('暂时无法确认独立服务是否运行，请恢复服务连接后重试；未修改网络配置。')

    if not service_supports_route_exclude(state):
        raise RuntimeError('当前已安装的网络服务版本不支持绕过 TUN 网段，请先重新安装配套版本的网络服务。')


def route_exclude_file():
    """返回自定义绕过 TUN 网段配置文件路径。"""
    return DATA / ROUTE_EXCLUDE_FILE


def read_route_exclude_bytes_bounded(path, *, preview=False):
    """限量读取绕过 TUN 的配置，只有只读预览允许返回超限标记字节。

    :param path: Path 类型的配置或备份文件路径。
    :param preview: 为真时允许多返回一个字节，供界面识别截断。
    :return: bytes 原文，文件不存在时返回 None。不可读或非预览读取超限时抛出 ValueError。
    """
    try:
        # 在同一文件句柄中判断是否超限，避免检查大小后文件被外部替换。
        with path.open('rb') as stream:
            payload = stream.read(ROUTE_EXCLUDE_MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ValueError('无法读取绕过 TUN 网段配置文件，请检查文件权限。') from error

    if not preview and len(payload) > ROUTE_EXCLUDE_MAX_BYTES:
        raise ValueError(ROUTE_EXCLUDE_OVERSIZE)

    return payload


def route_exclude_revision(payload):
    """按原始字节标识弹窗加载的文件，区分文件不存在与空文件。

    :param payload: bytes 原文或表示不存在的 None。
    :return: 字符串版本标识，包含注释和换行差异。
    """
    return 'missing' if payload is None else hashlib.sha256(payload).hexdigest()


class RouteExcludeChange(NamedTuple):
    """本次保存或恢复涉及的原文变更，None 表示对应时刻文件不存在。"""

    before: Optional[bytes]
    after: Optional[bytes]
    refresh_gateways: bool = False

    def check_current(self):
        """核对磁盘原文与变更起点，内容已变化时抛出 ValueError，无返回值。"""
        if read_route_exclude_bytes_bounded(route_exclude_file()) != self.before:
            raise ValueError(ROUTE_EXCLUDE_CONFLICT)

    def apply(self):
        """在提交时复核外部编辑，返回是否实际写入或删除了文件。"""
        path = route_exclude_file()
        if self.before == self.after:
            # 外部编辑后点击保存可能只重载内核，验证期间文件仍可能再次变化。
            self.check_current()
            return False

        if self.after is None:
            self.check_current()
            path.unlink()
            return True

        try:
            write_bytes_atomic(path, self.after, create_only=self.before is None, before_replace=self.check_current)
        except FileExistsError as error:
            raise ValueError(ROUTE_EXCLUDE_CONFLICT) from error

        return True


def create_route_exclude_template_if_missing(path):
    """仅在配置文件不存在时创建默认模板，避免覆盖并发创建的用户文件。

    :param path: Path 类型的绕过 TUN 配置文件路径。
    :return: 本次调用创建了模板时返回 True。
    """
    try:
        write_bytes_atomic(path, ROUTE_EXCLUDE_TEMPLATE.encode('utf-8'), create_only=True)
    except FileExistsError:
        return False

    return True


def split_lf_lines(normalized):
    """严格按 LF 拆分配置行，避免 str.splitlines() 吞掉 VT/FF/FS/GS/RS 等控制字符。

    :param normalized: 已统一换行为 LF 的文本。
    :return: 不含末尾空哨兵的逻辑行列表。
    """
    if not normalized:
        return []

    lines = normalized.split('\n')
    if normalized.endswith('\n'):
        lines.pop()
    return lines


def normalize_route_exclude_text(text):
    """统一换行符并校验绕过 TUN 配置文件的大小、行数与控制字符限制。

    :param text: 原始配置文本。
    :return: `(normalized_text, lines)` 二元组。
    """
    if not isinstance(text, str):
        raise ValueError('绕过 TUN 网段配置格式无效。')

    normalized = text.replace('\r\n', '\n').replace('\r', '\n')
    if len(normalized.encode('utf-8')) > ROUTE_EXCLUDE_MAX_BYTES:
        raise ValueError('绕过 TUN 网段配置文件超过 64 KiB 上限。')

    lines = split_lf_lines(normalized)
    if len(lines) > ROUTE_EXCLUDE_MAX_LINES:
        raise ValueError('绕过 TUN 网段配置文件超过 %d 行上限。' % ROUTE_EXCLUDE_MAX_LINES)

    for index, line in enumerate(lines, start=1):
        # 允许制表符与常规可见字符，拒绝全部 C0/C1 控制字符与 Unicode 行/段分隔符。
        if any(
            ch != '\t' and (
                ord(ch) < 32
                or ord(ch) == 127
                or ch in ('\u2028', '\u2029')
                or unicodedata.category(ch).startswith('C')
            )
            for ch in line
        ):
            raise ValueError('第 %d 行包含不支持的控制字符。' % index)

    return normalized, lines


def collapse_ipv4_min_prefix8(networks):
    """合并重叠或相邻 IPv4 网段，并将宽于 /8 的合并块重拆为对齐的 /8 块。

    :param networks: `ipaddress.IPv4Network` 可迭代对象。
    :return: 按起始地址升序排列的标准 CIDR 字符串列表。
    """
    if not networks:
        return []

    expanded = []
    for net in ipaddress.collapse_addresses(networks):
        if net.prefixlen < ROUTE_EXCLUDE_MIN_PREFIX:
            expanded.extend(net.subnets(new_prefix=ROUTE_EXCLUDE_MIN_PREFIX))
            continue

        expanded.append(net)

    return [str(net) for net in expanded]


class RouteExclusions(NamedTuple):
    """网段文件的声明值。网关的运行时解析结果仅由网络服务维护。"""

    custom: list[str]
    effective: list[str]
    gateways: list[str]
    gateway_private_cidrs: list[str]


def parse_route_exclude_text(text):
    """逐行解析并校验绕过 TUN 的网段和网关域名。

    :param text: 原始配置文本（支持整行与行尾 # 注释）。
    :return: RouteExclusions，包含手动网段、合并内置后的网段、网关域名与显式 100.64 网关私网段。
    """
    _, lines = normalize_route_exclude_text(text)
    return parse_route_exclude_lines(lines)


def parse_route_exclude_lines(lines):
    """校验已分行的配置并折叠网段，保存时复用原文规范化结果。

    :param lines: 已完成换行与控制字符校验的字符串列表。
    :return: RouteExclusions，域名按规范化后的全名去重排序。
    """
    custom_networks = []
    cgnat_gateway_networks = []
    gateways = set()

    for line_no, raw_line in enumerate(lines, start=1):
        entry = raw_line.partition('#')[0].strip()
        if not entry:
            continue

        if not ROUTE_EXCLUDE_TOKEN_PATTERN.match(entry):
            # 只对指定的完整域名关闭 Fake-IP，避免把拼错的 IP 或通配符当成网关。
            domain = entry.lower().removesuffix('.')
            if (not entry.isascii() or not DOMAIN_PATTERN.fullmatch(domain)
                    or domain.rsplit('.', 1)[-1].isdigit() or domain.endswith(('.local', '.lan'))):
                raise ValueError('第 %d 行无效（%s）：请填 IPv4、CIDR 或完整 VPN 网关域名，不带协议、端口或路径。'
                                 % (line_no, entry[:80]))

            gateways.add(domain)
            if len(gateways) > VPN_GATEWAY_LIMIT:
                raise ValueError('第 %d 行超出 VPN 网关域名上限（%d 个）。' % (line_no, VPN_GATEWAY_LIMIT))

            continue

        candidate = entry if '/' in entry else (entry + '/32')
        prefix = int(candidate.partition('/')[2])
        if not ROUTE_EXCLUDE_MIN_PREFIX <= prefix <= 32:
            raise ValueError('第 %d 行无效（%s）：掩码须在 /%d 至 /32 之间。' % (line_no, entry[:80], ROUTE_EXCLUDE_MIN_PREFIX))

        try:
            network = ipaddress.IPv4Network(candidate, strict=False)
        except ValueError:
            raise ValueError('第 %d 行无效（%s）：不是合法的 IPv4 网段。' % (line_no, entry[:80])) from None

        for reserved in RESERVED_ROUTE_EXCLUDE_NETWORKS:
            if network.overlaps(reserved):
                raise ValueError('第 %d 行无效（%s）：不能排除与 %s 重叠的保留网段。' % (line_no, entry[:80], reserved))

        # 完全落入内置私网基线的条目不占自定义公网额度；其中 100.64.0.0/10 条目额外用于放行网关内网解析。
        if any(network.subnet_of(builtin) for builtin in BUILTIN_ROUTE_EXCLUDE_NETWORKS):
            if network.subnet_of(CGNAT_GATEWAY_NETWORK):
                cgnat_gateway_networks.append(network)
            continue

        custom_networks.append(network)

    custom_cidrs = collapse_ipv4_min_prefix8(custom_networks)
    if len(custom_cidrs) > ROUTE_EXCLUDE_CUSTOM_LIMIT:
        raise ValueError('自定义绕过 TUN 网段折叠后共 %d 条，超过上限 %d 条。' % (len(custom_cidrs), ROUTE_EXCLUDE_CUSTOM_LIMIT))

    gateway_private_cidrs = collapse_ipv4_min_prefix8(cgnat_gateway_networks)
    if len(gateway_private_cidrs) > ROUTE_EXCLUDE_CUSTOM_LIMIT:
        raise ValueError('自定义 100.64 网关私网网段折叠后共 %d 条，超过上限 %d 条。'
                         % (len(gateway_private_cidrs), ROUTE_EXCLUDE_CUSTOM_LIMIT))

    effective_cidrs = collapse_ipv4_min_prefix8(list(BUILTIN_ROUTE_EXCLUDE_NETWORKS) + custom_networks)
    return RouteExclusions(custom_cidrs, effective_cidrs, sorted(gateways), gateway_private_cidrs)


def read_route_exclude_state():
    """容错读取绕过 TUN 配置文件供界面与只读查询使用，文件损坏时返回错误而不抛异常。

    :return: 包含原文、校验结果和文件版本的字典，无法完整读取时版本为 None。
    """
    path = route_exclude_file()
    base = {
        'path': str(path),
        'exists': False,
        'revision': None,
        'builtin': list(BUILTIN_ROUTE_EXCLUDE_ADDRESSES),
        'custom_cidrs': [],
        'gateways': [],
        'gateway_private_cidrs': [],
        'effective_cidrs': list(BUILTIN_ROUTE_EXCLUDE_ADDRESSES),
        'limit': ROUTE_EXCLUDE_CUSTOM_LIMIT,
        'text': '',
        'error': '',
    }
    try:
        raw_bytes = read_route_exclude_bytes_bounded(path, preview=True)
    except ValueError as error:
        base['exists'] = path.exists()
        base['error'] = str(error)
        return base

    if raw_bytes is None:
        base['revision'] = route_exclude_revision(None)
        return base

    base['exists'] = True
    if len(raw_bytes) > ROUTE_EXCLUDE_MAX_BYTES:
        # 截断预览不产生可提交的版本，防止把未显示的网段和注释覆盖掉。
        base['text'] = raw_bytes[:ROUTE_EXCLUDE_MAX_BYTES].decode('utf-8', errors='replace')
        base['error'] = '仅预览前 64 KiB，无法在此保存。' + ROUTE_EXCLUDE_OVERSIZE
        return base

    base['revision'] = route_exclude_revision(raw_bytes)
    try:
        raw_text = raw_bytes.decode('utf-8')
    except UnicodeDecodeError:
        # 保留替换解码后的文本供弹窗查看与修复，避免空白编辑框保存时静默清空原文件。
        base['text'] = raw_bytes.decode('utf-8', errors='replace').replace('\r\n', '\n').replace('\r', '\n')
        base['error'] = '绕过 TUN 网段配置文件不是有效的 UTF-8 文本，请修正后保存。'
        return base

    base['text'] = raw_text.replace('\r\n', '\n').replace('\r', '\n')
    try:
        exclusions = parse_route_exclude_text(raw_text)
    except ValueError as error:
        base['error'] = str(error)
        return base

    base['custom_cidrs'] = exclusions.custom
    base['effective_cidrs'] = exclusions.effective
    base['gateways'] = exclusions.gateways
    base['gateway_private_cidrs'] = exclusions.gateway_private_cidrs
    return base


def load_route_exclude_strict():
    """严格读取并校验绕过 TUN 配置文件，用于生成内核配置与启动连接前门控。

    :return: RouteExclusions，未配置时只包含内置网段。
    """
    raw_bytes = read_route_exclude_bytes_bounded(route_exclude_file())
    if raw_bytes is None:
        return RouteExclusions([], list(BUILTIN_ROUTE_EXCLUDE_ADDRESSES), [], [])

    try:
        raw_text = raw_bytes.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('绕过 TUN 网段配置文件不是有效的 UTF-8 文本，请先修正后再连接。') from None

    return parse_route_exclude_text(raw_text)


def config_has_custom_route_exclude(config):
    """判断内核配置中的 `tun.route-exclude-address` 是否包含内置私网之外的自定义项。

    :param config: 待应用的内核配置字典。
    :return: 含自定义扩展项时返回真。
    """
    tun = config.get('tun') if isinstance(config, dict) else None
    addresses = tun.get('route-exclude-address') if isinstance(tun, dict) else None
    if not isinstance(addresses, list):
        return False

    return addresses != list(BUILTIN_ROUTE_EXCLUDE_ADDRESSES)


def vpn_gateway_domains(config):
    """从固定局域网规则后的精确直连规则读取网关，普通白名单使用 DOMAIN-SUFFIX。

    :param config: 当前或待应用的内核配置字典。
    :return: 去掉内置 localhost 规则后的网关域名列表。
    """
    rules = config.get('rules', []) if isinstance(config, dict) else []

    return [rule.split(',')[1] for rule in rules[WHITELIST_INDEX:]
            if rule.startswith('DOMAIN,') and rule.endswith(',DIRECT')]


def ensure_vpn_gateway_supported(state):
    """检查网络服务能否同时处理网关 DNS 和路由。

    :param state: 当前服务状态字典。
    :return: 支持时无返回值，旧服务抛出升级提示。
    """
    ensure_route_exclude_supported(state)

    if VPN_GATEWAY_CAPABILITY not in state['capabilities']:
        raise RuntimeError('当前网络服务不支持网关地址保护和回滚，请先更新配套网络服务。')


def has_pending_route_exclude(active, effective_cidrs, gateways,
                              gateway_private_cidrs=None, running_private_cidrs=None):
    """判断磁盘网段、网关或自定义网关私网段是否尚未应用。动态 IP 不参与磁盘版本比较。

    :param active: 当前 `active.json` 配置字典。
    :param effective_cidrs: 磁盘文件解析后的有效网段列表。
    :param gateways: 规范化后的网关域名列表。
    :param gateway_private_cidrs: 磁盘文件声明的 100.64.0.0/10 网关私网网段。
    :param running_private_cidrs: 服务当前已生效的 100.64.0.0/10 网关私网网段。
    :return: 运行配置缺少或不同于磁盘集合时返回 true。
    """
    if vpn_gateway_domains(active) != gateways:
        return True

    if (gateway_private_cidrs is not None and isinstance(running_private_cidrs, list)
            and gateways and gateway_private_cidrs != running_private_cidrs):
        return True

    active_tun = active.get('tun') if isinstance(active, dict) else None
    active_exclude = active_tun.get('route-exclude-address') if isinstance(active_tun, dict) else None
    if isinstance(active_exclude, list):
        return active_exclude != effective_cidrs

    return effective_cidrs != list(BUILTIN_ROUTE_EXCLUDE_ADDRESSES)


def resolve_relay_choice(uid, source_config, preferences, explicit_relay=None):
    """根据订阅解析中转选择，用户明确指定的节点失效时直接报错。

    :param uid: 订阅标识。
    :param source_config: 订阅配置字典。
    :param preferences: 本机选择设置字典。
    :param explicit_relay: 用户本次指定的节点名或自动选择标识。
    :return: 中转名称，无可选节点且未指定时返回空字符串。
    """
    names = available_nodes(source_config)

    # 显式指定失效不能沿用旧选择，否则实际连接的线路会与用户选择不符。
    if explicit_relay is not None and explicit_relay != '':
        if explicit_relay == AUTO_RELAY:
            if not names:
                raise ValueError('当前订阅没有可用节点，无法使用自动选择。')
            return AUTO_RELAY

        if is_reserved_relay_name(explicit_relay) or explicit_relay not in names:
            raise ValueError('所选中转节点已不在订阅中，请刷新后重新选择。')
        return explicit_relay

    return _saved_relay_choice(uid, names, preferences)

def _saved_relay_choice(uid, names, preferences):
    """从已筛选的节点中恢复上次选择。

    :param uid: 订阅标识。
    :param names: 按订阅顺序排列的可选节点名列表。
    :param preferences: 本机选择设置字典。
    :return: 有效的历史中转名，失效时有节点则自动选择，否则返回空字符串。
    """
    saved = (preferences.get('relays') or {}).get(uid, '')
    if saved and not is_reserved_relay_name(saved) and saved in names:
        return saved

    # 自动选择本身是保留名，不在真实节点列表中。
    return AUTO_RELAY if names else ''


def require_settled():
    if (DATA / 'pending.json').exists():
        raise RuntimeError('上次配置操作尚未完成，请先恢复上次配置或停止独立服务，再修改订阅选择。')


def settings(create=False):
    path = DATA / 'settings.json'
    value = read_json(path, {})
    value.setdefault('current_subscription_uid', '')
    value.setdefault('selected_profile_id', '')
    value.setdefault('relays', {})
    if create and not value.get('controller_secret'):
        value['controller_secret'] = secrets.token_urlsafe(36)
        put_json(path, value)
    return value


def subscriptions():
    return read_json(DATA / 'subscriptions.json', [])


def profiles():
    return read_json(LIBRARY / 'profiles.json', [])


def subscription(uid):
    item = next((item for item in subscriptions() if item['uid'] == uid), None)
    if not item:
        raise ValueError('订阅不存在，请刷新列表。')
    return item


def cached(item):
    # 缓存文件由本程序 UUID 命名，不信任导入内容提供的路径。
    return read_json(cache_path(item), {})


def cache_path(item):
    version = '-' + str(uuid.UUID(item['cache_id'])) if item.get('cache_id') else ''
    return DATA / 'subscriptions' / (str(uuid.UUID(item['uid'])) + version + '.json')


def api(path, method='GET', body=None, timeout=5):
    if method != 'GET' or body is not None or path not in ('/configs', '/proxies', '/rules', '/version'):
        raise ValueError('只允许读取独立内核的公开状态。')
    # root 内核只监听服务私有 Unix socket；用户进程不能借 API 加载任意 root 路径。
    return service('api', path=path).get('data', {})


def keychain(action, identifier, password=''):
    return json.loads(run([executable(), '--keychain'], json.dumps({'action': action, 'id': identifier, 'password': password})))


def validated(profile):
    host = str(profile.get('server', '')).strip()
    protocol = profile.get('protocol', 'socks5')
    try:
        port = int(profile['port'])
    except (KeyError, ValueError, TypeError):
        raise ValueError('端口必须是 1 到 65535 的整数。') from None
    if not host or any(ch in host for ch in '/@ \n\r\t') or not 1 <= port <= 65535 or protocol not in ('socks5', 'http', 'https'):
        raise ValueError('代理地址、端口或协议不合法。')
    expected = str(profile.get('expected', '')).strip()
    if expected:
        try:
            ipaddress.ip_address(expected)
        except ValueError:
            raise ValueError('预期出口必须是合法 IP 地址。') from None
    return {'id': profile.get('id') or str(uuid.uuid4()), 'name': str(profile.get('name') or host),
            'server': host, 'port': port, 'protocol': protocol,
            'username': str(profile.get('username', '')), 'expected': expected,
            'expired': str(profile.get('expired', ''))}


def save(profile):
    value = validated(profile)
    entries = profiles()
    if profile.get('id') and not any(item['id'] == value['id'] for item in entries):
        raise ValueError('这条静态 IP 已不存在，请刷新后重新添加。')
    preserve = profile.get('id') and not profile.get('password') and not profile.get('replace_password')
    secret = keychain('get' if preserve else 'set', value['id'], profile.get('password', ''))
    if not secret.get('ok'):
        raise RuntimeError('钥匙串不可用，静态 IP 未保存。')
    updated = [value if item['id'] == value['id'] else item for item in entries]
    if not any(item['id'] == value['id'] for item in entries):
        updated.append(value)
    put_json(LIBRARY / 'profiles.json', updated)
    return {'profiles': updated, 'message': '静态 IP 已保存。'}


def delete_profile(identifier):
    entries = profiles()
    if not any(item['id'] == identifier for item in entries):
        raise ValueError('这条静态 IP 已不存在。')
    result = keychain('delete', identifier)
    if not result.get('ok'):
        raise RuntimeError('无法删除钥匙串记录，静态 IP 库未改动。')
    updated = [item for item in entries if item['id'] != identifier]
    put_json(LIBRARY / 'profiles.json', updated)
    return {'profiles': updated, 'message': '已删除静态 IP 记录；已经建立的连接和运行配置不受影响。'}


def import_csv(path):
    with open(path, encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        if not {'ip:port', 'username', 'password'}.issubset(reader.fieldnames or []):
            raise ValueError('CSV 需要包含 ip:port、username、password 三列。')
        rows = list(reader)
    if not rows:
        raise ValueError('CSV 为空。')
    candidates = []
    for row in rows:
        try:
            host, port = row['ip:port'].rsplit(':', 1)
        except (ValueError, AttributeError):
            raise ValueError('CSV 中存在不完整的代理地址。') from None
        host = host.strip('[]')
        try:
            ipaddress.ip_address(host)
            expected = host
        except ValueError:
            expected = ''
        value = dict(name=row.get('remark') or host, server=host, port=port,
                     protocol='socks5', username=row.get('username', ''), password=row.get('password', ''),
                     expected=expected, expired=row.get('expired', ''), replace_password=True)
        validated(value)
        candidates.append(value)
    count = 0
    for value in candidates:
        old = next((item for item in profiles() if (item['server'], item['port'], item['username']) ==
                    (value['server'], int(value['port']), value['username'])), None)
        if old:
            value['id'] = old['id']
        save(value)
        count += 1
    return {'profiles': profiles(), 'message': f'已导入或更新 {count} 条静态 IP，协议按 SOCKS5 保存。'}


def parse_yaml(path):
    # safe_load 不实例化 YAML 标签指向的对象；经 JSON 往返只保留基本类型，日期、NaN 等值按格式错误处理。
    try:
        value = yaml.safe_load(Path(path).read_text(encoding='utf-8'))
        return json.loads(json.dumps(value, allow_nan=False))
    except (OSError, UnicodeError, yaml.YAMLError, TypeError, ValueError, RecursionError):
        raise ValueError('无法读取订阅，请使用 Clash/Mihomo YAML 格式。') from None


# 支持本机订阅使用的协议及常见纯网络协议；不接受插件程序、私钥路径或证书文件。
PROXY_TYPES = {'anytls', 'vless', 'vmess', 'trojan', 'ss', 'socks5', 'http', 'hysteria2', 'hysteria', 'tuic'}
PROXY_KEYS = {'name', 'type', 'server', 'port', 'ports', 'mport', 'username', 'password', 'uuid',
              'udp', 'tls', 'sni', 'servername', 'skip-cert-verify', 'alpn', 'client-fingerprint',
              'fingerprint', 'network', 'flow', 'cipher', 'alterId', 'encryption', 'packet-encoding',
              'up', 'down', 'auth-str', 'auth', 'obfs', 'obfs-password', 'congestion-controller',
              'udp-relay-mode', 'disable-sni', 'reduce-rtt', 'heartbeat-interval', 'hop-interval',
              'reality-opts', 'ech-opts', 'ws-opts', 'grpc-opts', 'http-opts', 'h2-opts',
              'idle-session-check-interval', 'idle-session-timeout', 'min-idle-session', 'ip-version'}
# mihomo 通用字段 ip-version 只决定解析服务器地址时用 IPv4 还是 IPv6，不涉及外部程序或文件。
IP_VERSIONS = {'dual', 'ipv4', 'ipv6', 'ipv4-prefer', 'ipv6-prefer'}
NESTED_PROXY_KEYS = {
    'reality-opts': {'public-key', 'short-id'},
    'ech-opts': {'enable', 'config', 'query-server-name'},
    'ws-opts': {'path', 'headers', 'max-early-data', 'early-data-header-name', 'v2ray-http-upgrade', 'v2ray-http-upgrade-fast-open'},
    'grpc-opts': {'grpc-service-name'},
    'http-opts': {'method', 'path', 'headers'},
    'h2-opts': {'host', 'path'},
}
# 与 NetworkPolicy.swift 保持逐字段一致，用于自动池单节点预筛。
SWIFT_STRING_KEYS = frozenset({
    'name', 'type', 'server', 'password', 'username', 'uuid', 'cipher', 'sni', 'servername',
    'client-fingerprint', 'fingerprint', 'network', 'flow', 'encryption', 'packet-encoding',
    'obfs', 'obfs-password', 'auth', 'auth-str', 'ports', 'mport', 'congestion-controller',
    'udp-relay-mode',
})
SWIFT_BOOL_KEYS = frozenset({'udp', 'tls', 'skip-cert-verify', 'disable-sni', 'reduce-rtt'})
SWIFT_NUMBER_KEYS = frozenset({
    'alterId', 'heartbeat-interval', 'hop-interval',
    'idle-session-check-interval', 'idle-session-timeout', 'min-idle-session',
})
HTTP_HEADER_TOKEN_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~"
)


def is_clean_string(value, max_bytes=8192, allow_empty=True):
    """校验字符串 UTF-8 字节上限并排除 Unicode Cc/Cf 控制字符，与 Swift cleanString 对齐。"""
    if not isinstance(value, str):
        return False

    if not allow_empty and not value:
        return False

    if len(value.encode('utf-8')) > max_bytes:
        return False

    return not any(unicodedata.category(ch) in ('Cc', 'Cf') for ch in value)


def is_reserved_relay_name(name):
    """判断节点名是否命中保留名、内置路由动作或自动分组/内部代理前缀。"""
    if not isinstance(name, str):
        return True

    if name in BUILTIN_ROUTE_NAMES:
        return True

    if name in (EXIT_NAME, RELAY_NAME, AUTO_RELAY, AUTO_PRIMARY_GROUP_BASE, AUTO_BACKUP_GROUP_BASE):
        return True

    return name.startswith((AUTO_PRIMARY_GROUP_PREFIX, AUTO_BACKUP_GROUP_PREFIX, AUTO_PROXY_PREFIX))


def is_canonical_lowercase_uuid(value):
    """校验 36 位小写规范 UUID，与 Swift 策略解析保持大小写一致。"""
    if not isinstance(value, str) or len(value) != 36:
        return False

    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def is_auto_config(config):
    """判断配置是否采用多分组自动选点拓扑。"""
    return isinstance(config, dict) and isinstance(config.get('proxy-groups'), list) and len(config['proxy-groups']) > 1


def is_relay_only_config(config):
    """判断配置是否为仅中转模式（末条规则指向中转组而非静态出口）。"""
    rules = config.get('rules') if isinstance(config, dict) else None
    return isinstance(rules, list) and bool(rules) and rules[-1] == 'MATCH,' + RELAY_NAME


def _is_swift_int(value, low, high):
    return type(value) is int and low <= value <= high


def _is_swift_string_list(value, max_items=32, item_max=1024):
    return (isinstance(value, list) and len(value) <= max_items
            and all(is_clean_string(item, max_bytes=item_max) for item in value))


def _is_swift_headers(value, allow_arrays):
    if not isinstance(value, dict) or len(value) > 64:
        return False

    for header_name, header_val in value.items():
        if (not isinstance(header_name, str) or not header_name
                or len(header_name.encode('utf-8')) > 256
                or not all(ch in HTTP_HEADER_TOKEN_CHARS for ch in header_name)):
            return False

        if is_clean_string(header_val):
            continue

        if allow_arrays and _is_swift_string_list(header_val, max_items=16, item_max=8192):
            continue

        return False

    return True


def _is_swift_transport(key, value):
    allowed = NESTED_PROXY_KEYS.get(key)
    if not isinstance(value, dict) or allowed is None or not set(value).issubset(allowed):
        return False

    for field, item in value.items():
        if field == 'headers':
            if not _is_swift_headers(item, allow_arrays=(key == 'http-opts')):
                return False
            continue

        if field == 'host':
            if not _is_swift_string_list(item, max_items=32):
                return False
            continue

        if field == 'path':
            if is_clean_string(item):
                continue
            if key == 'http-opts' and _is_swift_string_list(item, max_items=32, item_max=8192):
                continue
            return False

        if field in ('enable', 'v2ray-http-upgrade', 'v2ray-http-upgrade-fast-open'):
            if type(item) is not bool:
                return False
            continue

        if field == 'max-early-data':
            if not _is_swift_int(item, 0, 65536):
                return False
            continue

        if not is_clean_string(item, max_bytes=16384):
            return False

    return True


def prepare_auto_pool_proxy(node, internal_name):
    """按 Swift NetworkPolicy 白名单逐节点预筛，返回可直接写入自动池的节点副本或不兼容时返回 None。"""
    if not isinstance(node, dict) or 'dialer-proxy' in node:
        return None

    if not is_clean_string(internal_name, max_bytes=512, allow_empty=False):
        return None

    if not set(node).issubset(PROXY_KEYS) or node.get('type') not in PROXY_TYPES:
        return None

    server = node.get('server')
    if not is_clean_string(server, max_bytes=253, allow_empty=False):
        return None

    if any(ch.isspace() or ch in '/@\\' for ch in server):
        return None

    raw_port = node.get('port')
    if isinstance(raw_port, bool):
        return None

    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None

    if not 1 <= port <= 65535:
        return None

    # 字符串端口先转为整数，其他字段按 Swift 策略类型逐项检查。
    copied = copy.deepcopy(node)
    copied['name'] = internal_name
    copied['port'] = port

    for key, value in copied.items():
        if key == 'port':
            continue

        if key == 'ip-version':
            if not isinstance(value, str) or value not in IP_VERSIONS:
                return None
            continue

        if key in SWIFT_STRING_KEYS:
            if not is_clean_string(value):
                return None
            continue

        if key in SWIFT_BOOL_KEYS:
            if type(value) is not bool:
                return None
            continue

        if key in SWIFT_NUMBER_KEYS:
            if not _is_swift_int(value, 0, 2147483647):
                return None
            continue

        if key in NESTED_PROXY_KEYS:
            if not _is_swift_transport(key, value):
                return None
            continue

        if key == 'alpn':
            if not _is_swift_string_list(value, max_items=32, item_max=256):
                return None
            continue

        if key in ('up', 'down'):
            if not (is_clean_string(value, max_bytes=32) or _is_swift_int(value, 0, 2147483647)):
                return None
            continue

        return None

    return copied


def filtered_subscription(config):
    """按保留名和内置路由类型过滤原始或历史缓存订阅，保留合法的真实代理对象。"""
    if not isinstance(config, dict) or not isinstance(config.get('proxies'), list):
        return {'proxies': []}

    proxies = []
    seen = set()
    for node in config['proxies']:
        if not isinstance(node, dict):
            continue

        name = node.get('name')
        if not isinstance(name, str) or not name or is_reserved_relay_name(name) or name in seen:
            continue

        if node.get('type') in ('direct', 'reject', 'compatible') or 'dialer-proxy' in node:
            continue

        seen.add(name)
        proxies.append(node)

    return {'proxies': proxies}


def validate_proxy_fields(node):
    if node.get('type') not in PROXY_TYPES:
        raise ValueError('订阅包含此独立版本暂不支持的协议。')
    if set(node) - PROXY_KEYS:
        raise ValueError('订阅节点包含暂不支持的高级字段；未执行或载入外部插件。')
    for key, allowed in NESTED_PROXY_KEYS.items():
        if key in node and (not isinstance(node[key], dict) or set(node[key]) - allowed):
            raise ValueError('订阅节点的传输选项不受支持。')
    if 'ip-version' in node and node['ip-version'] not in IP_VERSIONS:
        raise ValueError('订阅节点的 ip-version 取值不受支持。')
    if not isinstance(node.get('server'), str) or not node['server'] or any(ch in node['server'] for ch in '/@ \r\n\t'):
        raise ValueError('订阅节点服务器地址不合法。')
    try:
        if isinstance(node['port'], bool):
            raise ValueError()
        port = int(node['port'])
        if not 1 <= port <= 65535:
            raise ValueError()
    except (KeyError, ValueError, TypeError):
        raise ValueError('订阅节点端口不合法。') from None
    return port


def numeric_ports(nodes):
    # 部分机场把端口写成字符串 '601'；网络服务只接受数字端口，统一转换后再交给内核。
    return [{**node, 'port': int(node['port'])} if isinstance(node.get('port'), str) else node for node in nodes]


def normalize_subscription(config):
    if not isinstance(config, dict) or not isinstance(config.get('proxies'), list):
        raise ValueError('订阅需要包含 proxies 节点列表；此版本暂不支持只有 proxy-providers 或 Base64 链接的订阅。')
    nodes = []
    names = set()
    for node in config['proxies']:
        if not isinstance(node, dict) or not isinstance(node.get('name'), str) or not node.get('type'):
            raise ValueError('订阅中存在格式不完整的节点。')
        name = node['name']
        if is_reserved_relay_name(name):
            continue
        if name in names:
            raise ValueError('订阅包含重复的节点名称，请修正后导入。')
        if node['type'] in ('direct', 'reject', 'compatible'):
            continue
        port = validate_proxy_fields(node)
        names.add(name)
        nodes.append({**copy.deepcopy(node), 'port': port})
    if not nodes:
        raise ValueError('订阅没有可用代理节点。')
    return {'proxies': nodes}


INFO_NODE_WORDS = ('剩余', '重置', '到期', '官网', '发布页', '全红', '流量', '套餐',
                   'expire', 'traffic', 'remaining', 'reset', 'website')
# 「0 GB | 150 GB」这类用量信息节点：名称里带流量单位且含分隔符。
INFO_NODE_USAGE = re.compile(r'\d+(\.\d+)?\s*[KMGT]i?B\s*[|/]', re.IGNORECASE)


def _is_info_node(name):
    """识别订阅用来展示套餐信息的节点。

    :param name: 原始节点名字符串。
    :return: 名称包含套餐关键词或流量说明时为 True。
    """
    lower_name = name.lower()

    return any(word in lower_name for word in INFO_NODE_WORDS) or INFO_NODE_USAGE.search(name) is not None

def _selectable_proxies(config):
    """按订阅顺序遍历可供用户或自动选点使用的代理。

    :param config: 原始或缓存的订阅配置字典。
    :yield: 去重并排除套餐信息后的原始节点字典。
    """

    # 套餐说明只从可选列表中排除，手动配置和测速一致性校验仍使用完整代理清单。
    for node in filtered_subscription(config)['proxies']:
        if not _is_info_node(node['name']):
            yield node

def available_nodes(config):
    """读取订阅中的可选节点名称。

    :param config: 原始或缓存的订阅配置字典。
    :return: 保持订阅顺序和原始大小写的节点名列表。
    """

    return [node['name'] for node in _selectable_proxies(config)]


def _chunk_auto_groups(names, prefix):
    groups = []
    for index in range(0, len(names), AUTO_GROUP_LIMIT):
        chunk = names[index:index + AUTO_GROUP_LIMIT]
        groups.append({
            'name': prefix + str(len(groups) + 1),
            'type': 'select',
            'proxies': chunk,
        })
    return groups


def _collect_auto_candidates(uid, raw_config, limit):
    """按订阅顺序提取通过 Swift 策略预筛的候选节点。

    :param uid: 订阅标识。
    :param raw_config: 订阅缓存字典。
    :param limit: 本池剩余的候选名额。
    :return: 使用内部名称的代理字典列表。
    """
    collected = []

    # 保持订阅顺序，只有通过字段校验的节点才占用名额。
    for node in _selectable_proxies(raw_config):
        if len(collected) >= limit:
            break

        internal_name = f"{AUTO_PROXY_PREFIX}{uid}:{node['name']}"
        prepared = prepare_auto_pool_proxy(node, internal_name)
        if prepared is None:
            continue

        collected.append(prepared)

    return collected


def build_auto_pool(primary_uid, entries=None, cache_overrides=None):
    """按目标主订阅及本次订阅目录构建确定的主备自动池与固定拓扑，不传入多余目录元数据。

    :param primary_uid: 目标主机场小写规范 UID
    :param entries: 可选订阅目录快照；未提供时读取磁盘目录
    :param cache_overrides: 可选按 UID 覆盖的新订阅缓存，供更新事务复用
    :return: 包含 proxies、proxy_groups、subscription_names 与 warnings 的字典
    """
    if not is_canonical_lowercase_uuid(primary_uid):
        raise ValueError('当前订阅标识不符合自动选择格式要求。')

    catalog = subscriptions() if entries is None else entries
    overrides = cache_overrides or {}
    primary_item = next((entry for entry in catalog if entry.get('uid') == primary_uid), None)
    if primary_item is None:
        raise ValueError('当前订阅不存在，请刷新列表。')

    primary_raw = overrides[primary_uid] if primary_uid in overrides else cached(primary_item)
    primary_proxies = _collect_auto_candidates(primary_uid, primary_raw, AUTO_POOL_LIMIT)
    if not primary_proxies:
        raise ValueError('当前订阅没有可用于自动选择的有效节点。')

    subscription_names = {primary_uid: str(primary_item.get('name') or '当前订阅')}
    backup_proxies = []
    warnings = []

    for item in catalog:
        uid = item.get('uid', '')
        if uid == primary_uid:
            continue

        # 备用池满 256 个后停止读取剩余备用缓存。
        if len(backup_proxies) >= AUTO_POOL_LIMIT:
            break

        if not is_canonical_lowercase_uuid(uid):
            warnings.append('已跳过一个标识异常的备用订阅。')
            continue

        try:
            source = overrides[uid] if uid in overrides else read_json(cache_path(item), None)
        except (OSError, ValueError, TypeError):
            warnings.append('已跳过缓存无法读取的备用订阅「' + str(item.get('name') or '备用订阅') + '」。')
            continue

        if not isinstance(source, dict):
            warnings.append('已跳过缺少缓存的备用订阅「' + str(item.get('name') or '备用订阅') + '」。')
            continue

        remaining = AUTO_POOL_LIMIT - len(backup_proxies)
        picked = _collect_auto_candidates(uid, source, remaining)
        if not picked:
            warnings.append('已跳过无可用节点的备用订阅「' + str(item.get('name') or '备用订阅') + '」。')
            continue

        backup_proxies.extend(picked)
        subscription_names[uid] = str(item.get('name') or '备用订阅')

    primary_groups = _chunk_auto_groups([node['name'] for node in primary_proxies], AUTO_PRIMARY_GROUP_PREFIX)
    backup_groups = _chunk_auto_groups([node['name'] for node in backup_proxies], AUTO_BACKUP_GROUP_PREFIX)
    outer_group = {
        'name': RELAY_NAME,
        'type': 'select',
        'proxies': ['REJECT'] + [group['name'] for group in primary_groups + backup_groups],
    }

    return {
        'primary_uid': primary_uid,
        'proxies': primary_proxies + backup_proxies,
        'proxy_groups': primary_groups + backup_groups + [outer_group],
        'primary_count': len(primary_proxies),
        'backup_count': len(backup_proxies),
        'subscription_names': subscription_names,
        'warnings': warnings,
    }


def node_digest(node):
    # 摘要包含完整节点字段，凭据或传输选项改变后不可复用旧延迟。
    encoded = json.dumps(node, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(encoded.encode('utf-8')).hexdigest()


def read_node_delay_cache():
    try:
        value = read_json(DATA / 'node-delays.json', {})
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        # 延迟缓存不是连接配置；损坏时只丢弃延迟，不阻止状态页面打开。
        return {}


def prune_node_delay_cache(active_uids):
    """按有效订阅集合裁剪节点测速缓存，清理已删除订阅的残留条目。

    :param active_uids: 当前保留的订阅 UID 集合。
    :return: 无。
    """
    cache_file = DATA / 'node-delays.json'
    if not cache_file.exists():
        return

    try:
        # 独立短锁只保护缓存文件读改写，与长耗时测速锁分离，避免删除订阅时被在途测速跳过。
        descriptor = os.open(DATA / NODE_DELAY_CACHE_LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(descriptor, 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            cache = read_node_delay_cache()
            cleaned = {key: value for key, value in cache.items() if key in active_uids}
            if len(cleaned) != len(cache):
                put_json(cache_file, cleaned)
    except OSError:
        pass


def valid_node_delay(result):
    if not isinstance(result, dict) or result.get('status') not in ('ok', 'timeout', 'error'):
        return False
    delay = result.get('delay_ms')
    if result['status'] == 'ok':
        return type(delay) is int and 1 <= delay <= NODE_DELAY_MAX_MS
    return 'delay_ms' not in result


def cached_node_delays(uid, config):
    """读取订阅中可选节点的测速结果。

    :param uid: 订阅标识。
    :param config: 订阅配置字典。
    :return: 以节点名为键的有效测速结果字典。
    """

    return _cached_delays_for_proxies(uid, _selectable_proxies(config))

def _cached_delays_for_proxies(uid, proxies):
    """按本次筛选出的节点逐个核对测速缓存。

    :param uid: 订阅标识。
    :param proxies: 按订阅顺序提供可选代理字典的可迭代对象。
    :return: 不包含节点凭据和摘要的测速结果字典。
    """
    records = read_node_delay_cache().get(uid, {})
    if not isinstance(records, dict) or not records:
        return {}

    # 同名节点改过凭据或传输选项时，不能显示旧配置测得的延迟。
    result = {}
    for node in proxies:
        name = node['name']
        entry = records.get(name)
        if (not valid_node_delay(entry) or entry.get('measurement_version') != NODE_DELAY_MEASUREMENT_VERSION or
                entry.get('method') != NODE_DELAY_METHOD or
                entry.get('digest') != node_digest(node)):
            continue

        try:
            datetime.datetime.fromisoformat(entry['tested_at'])
        except (KeyError, TypeError, ValueError):
            continue

        result[name] = {'status': entry['status'], 'tested_at': entry['tested_at']}
        if entry['status'] == 'ok':
            result[name]['delay_ms'] = entry['delay_ms']

    return result


def node_delay_context(uid, running=True):
    if settings().get('current_subscription_uid') != uid:
        raise ValueError('只能检测当前所选订阅的节点，请刷新订阅列表。')
    source = normalize_subscription(cached(subscription(uid)))
    source_nodes = {node['name']: node_digest(node) for node in source.get('proxies', [])}
    if not running:
        return source, source_nodes
    active = read_json(DATA / 'active.json', {})
    if not isinstance(active, dict):
        raise RuntimeError('缺少当前运行配置记录，请重新连接当前订阅后检测。')
    active_nodes = {node['name']: node_digest(node) for node in active.get('proxies', []) if node.get('name') != EXIT_NAME}
    if not source_nodes or source_nodes != active_nodes:
        raise RuntimeError('订阅节点与正在使用的配置不一致，请重新连接当前订阅后检测。')
    return source, source_nodes


def physical_default_interface():
    try:
        output = run(['/sbin/route', '-n', 'get', 'default'], timeout=1)
    except (RuntimeError, OSError):
        raise RuntimeError('无法确认物理网络接口，已停止离线测速；当前 VPN 保持不变。') from None
    interfaces = re.findall(r'^\s*interface:\s*(\S+)\s*$', output, re.MULTILINE)
    # macOS 的 Wi-Fi/以太网使用 enN；不接受隧道、回环或未知接口后回落默认路由。
    if len(interfaces) != 1 or not re.fullmatch(r'en[0-9]{1,3}', interfaces[0]):
        raise RuntimeError('默认路由未指向可确认的物理网络接口，无法安全进行离线测速。')
    return interfaces[0]


def offline_delay_config(nodes, interface, socket_path, secret):
    if not re.fullmatch(r'en[0-9]{1,3}', interface):
        raise ValueError('离线测速网络接口不合法。')
    normalized = normalize_subscription({'proxies': nodes})['proxies']
    if not 1 <= len(normalized) <= NODE_DELAY_MAX_NAMES or len(normalized) != len(nodes):
        raise ValueError('离线测速节点数量不正确。')
    resolver = ['https://223.5.5.5/dns-query#DIRECT']
    return {'mixed-port': 0, 'port': 0, 'socks-port': 0, 'redir-port': 0, 'tproxy-port': 0,
            'allow-lan': False, 'bind-address': '127.0.0.1', 'mode': 'rule', 'ipv6': False,
            'log-level': 'silent', 'find-process-mode': 'off', 'interface-name': interface,
            'tcp-concurrent': True, 'unified-delay': True, 'geodata-mode': False, 'geo-auto-update': False,
            'external-controller-unix': str(socket_path), 'secret': secret,
            'profile': {'store-selected': False, 'store-fake-ip': False},
            'tun': {'enable': False},
            'dns': {'enable': True, 'listen': '127.0.0.1:0', 'ipv6': False,
                    'enhanced-mode': 'redir-host', 'respect-rules': True,
                    'default-nameserver': resolver[:], 'nameserver': resolver[:],
                    'proxy-server-nameserver': resolver[:], 'direct-nameserver': resolver[:]},
            'proxies': normalized, 'proxy-groups': [], 'rules': ['MATCH,DIRECT']}


def offline_probe_api(socket_path, secret, path, timeout):
    # curl 仅连接此临时目录中的 Unix socket；令牌通过 stdin 传递，不进入进程参数。
    args = ['/usr/bin/curl', '-q', '--silent', '--show-error', '--max-time', str(timeout),
            '--connect-timeout', str(min(0.5, timeout)), '--proxy', '', '--noproxy', '*',
            '--path-as-is', '--unix-socket', str(socket_path), '--header', '@-',
            '--max-filesize', '65536', '--write-out', '\n%{http_code}', 'http://localhost' + path]
    try:
        response = subprocess.run(args, input='Authorization: Bearer ' + secret + '\n',
                                  text=True, encoding='utf-8', errors='replace', capture_output=True, timeout=timeout,
                                  env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(Path(socket_path).parent), 'LANG': 'en_US.UTF-8'})
    except subprocess.TimeoutExpired:
        return 28, 0, {}
    except OSError:
        return -1, 0, {}
    body, separator, http_text = response.stdout.rpartition('\n')
    status = int(http_text) if separator and http_text.isdigit() else 0
    try:
        payload = json.loads(body) if len(body) <= 65536 else {}
    except ValueError:
        payload = {}
    return response.returncode, status, payload if isinstance(payload, dict) else {}


def offline_probe_node(name, socket_path, secret, deadline):
    budget = min(NODE_DELAY_MAX_MS / 1000 + 0.5, deadline - time.monotonic())
    if CANCEL_PROBES.is_set():
        return {'name': name, 'status': 'error'}
    if budget <= 0:
        return {'name': name, 'status': 'timeout'}
    encoded = urllib.parse.quote(name, safe='').replace('.', '%2E')
    path = '/proxies/' + encoded + '/delay?url=http%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204&timeout=' + str(NODE_DELAY_MAX_MS)
    code, status, payload = offline_probe_api(socket_path, secret, path, budget)
    if code == 28 or status == 504:
        return {'name': name, 'status': 'timeout'}
    result = {'name': name, 'status': 'ok', 'delay_ms': payload.get('delay')}
    return result if code == 0 and status == 200 and valid_node_delay(result) else {'name': name, 'status': 'error'}


def stop_offline_probe(process):
    if process is None or process.poll() is not None:
        return
    # start_new_session 保证只终止本次临时内核的进程组，不按进程名查杀其他 VPN。
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=0.4)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            raise RuntimeError('临时测速内核未能按期退出，请稍后重试；未修改系统网络配置。') from None


def offline_delay_total_seconds(count):
    """一个临时内核测完全部节点：启动预算 + 按并发分轮的探测预算 + 回收余量。"""
    rounds = -(-count // NODE_DELAY_CONCURRENCY)
    return OFFLINE_DELAY_STARTUP_SECONDS + 2.0 + rounds * (NODE_DELAY_MAX_MS / 1000 + 0.6) + 1.0


def offline_node_delays(nodes):
    deadline = time.monotonic() + offline_delay_total_seconds(len(nodes))
    work_deadline = deadline - 1.0  # 留出 TERM/KILL 与回收进程的时间。
    core = resources() / 'mihomo'
    if not core.is_file():
        raise RuntimeError('应用缺少测速内核，请重新安装完整版本。')
    interface = physical_default_interface()
    # Darwin Unix socket 路径上限较短；目录 0700 是主要隔离边界，不能只依赖令牌。
    with tempfile.TemporaryDirectory(prefix='se-delay-', dir='/tmp') as directory:
        root = Path(directory)
        os.chmod(root, 0o700)
        socket_path = root / 'c.sock'
        secret = secrets.token_urlsafe(32)
        config = offline_delay_config(nodes, interface, socket_path, secret)
        path = root / 'config.json'
        put_json(path, config)
        environment = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(root), 'LANG': 'en_US.UTF-8'}
        process = None
        try:
            checked = subprocess.run([str(core), '-t', '-d', str(root), '-f', str(path)],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     timeout=min(2.0, max(0.01, work_deadline - time.monotonic())), env=environment)
            if checked.returncode:
                raise RuntimeError('离线测速配置未通过内核校验，未改动当前网络。')
            process = subprocess.Popen([str(core), '-d', str(root), '-f', str(path)],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       start_new_session=True, env=environment, cwd=root)
            startup_deadline = min(time.monotonic() + OFFLINE_DELAY_STARTUP_SECONDS, work_deadline)
            ready = False
            while time.monotonic() < startup_deadline:
                if process.poll() is not None:
                    break
                if socket_path.exists():
                    os.chmod(socket_path, 0o600)
                    budget = min(0.25, max(0.01, startup_deadline - time.monotonic()))
                    code, status, payload = offline_probe_api(socket_path, secret, '/version', budget)
                    if code == 0 and status == 200 and payload.get('version'):
                        ready = True
                        break
                time.sleep(min(0.03, max(0, startup_deadline - time.monotonic())))
            if not ready:
                raise RuntimeError('临时测速内核未能在 3 秒内就绪，当前 VPN 保持不变。')
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(NODE_DELAY_CONCURRENCY, len(nodes))) as pool:
                jobs = [pool.submit(offline_probe_node, node['name'], socket_path, secret, work_deadline) for node in nodes]
                return {'results': [job.result() for job in jobs]}
        except subprocess.TimeoutExpired:
            raise RuntimeError('离线测速准备超时，当前 VPN 保持不变。') from None
        except OSError:
            raise RuntimeError('无法启动或访问临时测速内核，当前 VPN 保持不变。') from None
        finally:
            stop_offline_probe(process)


def node_delays(uid, names):
    """检测当前订阅中的指定节点，配置未变时合并本批测速结果。

    :param uid: 当前订阅标识。
    :param names: 按请求顺序排列的节点名列表。
    :return: 订阅标识及本批节点的测速结果字典。
    """
    invalid_names = f'延迟检测需要订阅编号和 1–{NODE_DELAY_MAX_NAMES} 个不重复的节点名称。'
    if (not isinstance(uid, str) or not uid or not isinstance(names, list) or
            not 1 <= len(names) <= NODE_DELAY_MAX_NAMES or
            any(not isinstance(name, str) or not name for name in names)):
        raise ValueError(invalid_names)

    requested = set(names)
    if len(requested) != len(names):
        raise ValueError(invalid_names)

    if any(is_reserved_relay_name(name) for name in names):
        raise ValueError('只能检测当前订阅中可用的机场节点。')

    require_settled()
    state = known_service_status(allow_stopped_error=True)
    running = bool(state.get('running'))

    # 仅在服务运行且当前配置为自动模式时拦截手动测速；停止后由界面按编辑草稿决定，不读磁盘拦截。
    if running:
        active_cfg = read_json(DATA / 'active.json', None)
        if state.get('auto_relay') or is_auto_config(active_cfg):
            raise ValueError('自动选择模式运行中不支持手动节点测速。')

    # 摘要已覆盖当前订阅全部规范化代理，只需对本次请求的名称排除套餐信息。
    source, digests = node_delay_context(uid, running=running)
    if any(name not in digests or _is_info_node(name) for name in names):
        raise ValueError('只能检测当前订阅中可用的机场节点。')

    # 运行中的服务只接收名称，离线测速才需要按请求顺序组装完整节点。
    if running:
        response = service('node_delays', names=names)
    else:
        by_name = {node['name']: node for node in source['proxies'] if node['name'] in requested}
        response = offline_node_delays([by_name[name] for name in names])

    # 响应顺序可不同，数量和名称集合必须同时匹配，防止漏测、重复或混入其他节点。
    results = response.get('results')
    if (not isinstance(results, list) or len(results) != len(names) or
            any(not valid_node_delay(item) or not isinstance(item.get('name'), str) for item in results) or
            {item['name'] for item in results} != requested):
        raise RuntimeError('节点延迟结果格式不正确，请刷新后重试。')

    # 测速期间开始了连接、切换或停止：结果可能测在正在切换的内核上，整轮丢弃。
    if CANCEL_PROBES.is_set():
        raise RuntimeError('节点测速已被新的网络操作中止。')

    # 其他进程可能在检测期间改动选择或缓存，不能把结果归到新配置上。
    _, latest_digests = node_delay_context(uid, running=running)
    if latest_digests != digests:
        raise RuntimeError('检测期间订阅节点发生变化，请重新检测。')

    tested_at = now()
    measured = {}
    new_records = {}
    for entry in results:
        name = entry['name']
        public = {'status': entry['status'], 'tested_at': tested_at}
        if entry['status'] == 'ok':
            public['delay_ms'] = entry['delay_ms']
        measured[name] = public
        new_records[name] = {
            **public,
            'digest': digests[name],
            'measurement_version': NODE_DELAY_MEASUREMENT_VERSION,
            'method': NODE_DELAY_METHOD,
        }

    # 用短锁串行化缓存文件读改写；若测速期间订阅已被删除，只裁剪旧条目、不再复活已删订阅。
    cache_file = DATA / 'node-delays.json'
    descriptor = os.open(DATA / NODE_DELAY_CACHE_LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(descriptor, 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cache = read_node_delay_cache()
        active_uids = {entry['uid'] for entry in subscriptions()}
        cleaned = {key: value for key, value in cache.items() if key in active_uids}
        if uid not in active_uids:
            if cache_file.exists() and len(cleaned) != len(cache):
                put_json(cache_file, cleaned)
            return {'subscription_uid': uid, 'node_delays': measured}

        previous = cleaned.get(uid, {})
        previous = previous if isinstance(previous, dict) else {}
        records = {name: entry for name, entry in previous.items()
                   if isinstance(entry, dict) and entry.get('measurement_version') == NODE_DELAY_MEASUREMENT_VERSION and
                   entry.get('method') == NODE_DELAY_METHOD and
                   name in digests and entry.get('digest') == digests[name]}
        records.update(new_records)
        cleaned[uid] = records
        put_json(cache_file, cleaned)

    return {'subscription_uid': uid, 'node_delays': measured}


def validation_cache_key(config, root):
    """只计算校验身份；凭据参与摘要，但配置、路径和凭据均不落入缓存。"""
    try:
        geodata = root / 'geodata'
        # 这两个文件随应用一起分发，缺失时绝不复用旧的成功结果。
        if not all((geodata / name).is_file() for name in ('geosite.dat', 'Country.mmdb')):
            return None
        paths = [root / 'mihomo']
        # Mihomo 在工作目录创建的运行缓存不属于规则资源；不能令它反复失效。
        ignored = {'cache.db', 'cache.db-wal', 'cache.db-shm', 'cache.db-journal', '.DS_Store'}
        paths.extend(sorted(path for path in geodata.rglob('*') if path.name not in ignored and path.is_file()))
        identities = []
        for path in paths:
            resolved = path.resolve(strict=True)
            info = resolved.stat()
            identities.append({'path': str(resolved), 'device': info.st_dev, 'inode': info.st_ino,
                               'size': info.st_size, 'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns})
        encoded = json.dumps(config, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
        fingerprint = {'version': VALIDATION_CACHE_VERSION,
                       'config': hashlib.sha256(encoded.encode('utf-8')).hexdigest(), 'resources': identities}
        payload = json.dumps(fingerprint, sort_keys=True, separators=(',', ':')).encode('utf-8')
        return hashlib.sha256(payload).hexdigest()
    except (OSError, TypeError, ValueError):
        # 缓存只是性能优化，无法读取资源身份时继续正常校验。
        return None


def validation_cache_entries():
    try:
        value = read_json(DATA / VALIDATION_CACHE_FILE, {})
        if (not isinstance(value, dict) or set(value) != {'version', 'entries'} or
                type(value['version']) is not int or value['version'] != VALIDATION_CACHE_VERSION or
                not isinstance(value['entries'], list) or len(value['entries']) > VALIDATION_CACHE_LIMIT):
            return []
        for entry in value['entries']:
            if (not isinstance(entry, dict) or set(entry) != {'digest', 'validated_at'} or
                    not isinstance(entry['digest'], str) or not re.fullmatch(r'[0-9a-f]{64}', entry['digest']) or
                    not isinstance(entry['validated_at'], str)):
                return []
            timestamp = datetime.datetime.fromisoformat(entry['validated_at'])
            if timestamp.tzinfo is None:
                return []
        return value['entries']
    except (OSError, TypeError, ValueError, KeyError):
        return []


def remember_validation(digest):
    entries = [entry for entry in validation_cache_entries() if entry['digest'] != digest]
    entries.append({'digest': digest, 'validated_at': now()})
    try:
        put_json(DATA / VALIDATION_CACHE_FILE,
                 {'version': VALIDATION_CACHE_VERSION, 'entries': entries[-VALIDATION_CACHE_LIMIT:]})
    except (OSError, TypeError, ValueError):
        # 写入失败不能把真实校验成功变成失败。
        pass


def validate_core(config):
    root = resources()
    core = root / 'mihomo'
    if not core.is_file():
        raise RuntimeError('应用中缺少独立内核，请重新构建或安装完整版本。')
    digest = validation_cache_key(config, root)
    if digest is not None and any(entry['digest'] == digest for entry in validation_cache_entries()):
        return True
    with tempfile.TemporaryDirectory(prefix='static-exit-validate-') as directory:
        candidate = Path(directory) / 'config.json'
        put_json(candidate, config)
        try:
            run([str(core), '-t', '-d', str(root / 'geodata'), '-f', str(candidate)], timeout=25)
        except RuntimeError:
            raise ValueError('内核配置校验失败；请检查订阅节点是否受当前内核支持。原配置保持不变。') from None
    # 校验中资源被替换时不缓存；特权服务仍会独立执行策略检查与内核校验。
    if digest is not None and digest == validation_cache_key(config, root):
        remember_validation(digest)
    return False


def validate_subscription(config):
    validate_core({'proxies': copy.deepcopy(config['proxies']), 'proxy-groups': [],
                   'rules': ['MATCH,DIRECT'], 'mode': 'rule', 'tun': {'enable': False}, 'dns': {'enable': False}})


def static_proxy(profile):
    secret = keychain('get', profile['id'])
    if not secret.get('ok'):
        raise RuntimeError('无法读取所选静态 IP 的钥匙串密码。')
    proxy = {'name': EXIT_NAME, 'type': 'http' if profile['protocol'] == 'https' else profile['protocol'],
             'server': profile['server'], 'port': profile['port'], 'username': profile['username'],
             'password': secret.get('password', ''), 'udp': False, 'dialer-proxy': RELAY_NAME}
    if profile['protocol'] == 'https':
        proxy['tls'] = True
    return proxy


def app_entry(text):
    path = str(text).strip().rstrip('/')
    if len(path.encode()) > 1024 or not APP_PATH_PATTERN.match(path) or any(part in ('.', '..') for part in path.split('/')):
        return None
    return path


def process_rule(path):
    """应用路径转为进程路径正则：转义全部正则元字符，锚定开头并要求路径分隔符，避免误配同名前缀。"""
    return 'PROCESS-PATH-REGEX,^' + ''.join('\\' + char if char in REGEX_SPECIAL else char for char in path) + '/,DIRECT'


def wildcard_entry(pattern):
    """只有前导 *. 的条目按后缀处理；其余含 * 或 ? 的条目作为通配符，防止 *.com 这类过宽的写法。"""
    if not WILDCARD_PATTERN.match(pattern):
        return None
    tail = pattern[max(pattern.rfind('*'), pattern.rfind('?')) + 1:]
    domain = tail[1:] if tail.startswith('.') else ''
    return pattern if '.' in domain and DOMAIN_PATTERN.match(domain) else None


def whitelist_entry(text):
    """把一行输入规范化为 .app 路径、域名或 IP/网段；网址取主机名，*.、前导点与端口忽略。无法识别返回 None。"""
    if str(text).strip().startswith('/'):
        return app_entry(text)
    value = str(text).strip().lower()
    if not value or len(value) > 2048:
        return None
    pattern = value.lstrip('*+.') if value.startswith(('*.', '+.')) else value
    # 网址的查询串也含 ?，带 / 的输入一律按网址取主机名。
    if '/' not in value and ('*' in pattern or '?' in pattern):
        return wildcard_entry(pattern)
    candidates = [value]
    try:
        host = urllib.parse.urlsplit(value if '://' in value else '//' + value).hostname
    except ValueError:
        host = None
    if host:
        candidates.append(host)
    for candidate in candidates:
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        # /0 等于全部直连，不是白名单。
        if network.prefixlen == 0:
            return None
        return str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)
    domain = (host or '').lstrip('*+.').rstrip('.')
    try:
        domain = domain.encode('idna').decode('ascii')
    except UnicodeError:
        return None
    return domain if '.' in domain and DOMAIN_PATTERN.match(domain) else None


def normalize_whitelist(entries):
    if not isinstance(entries, list):
        raise ValueError('白名单格式无效。')
    result, invalid = [], []
    for line in entries:
        if not str(line).strip():
            continue
        entry = whitelist_entry(line)
        if entry is None:
            invalid.append(str(line).strip()[:80])
        elif entry not in result:
            result.append(entry)
    if invalid:
        raise ValueError('无法识别为域名或 IP：' + '、'.join(invalid[:5]) + ('等' if len(invalid) > 5 else '') + '。')
    if len(result) > WHITELIST_LIMIT:
        raise ValueError('白名单最多 %d 条。' % WHITELIST_LIMIT)
    return result


def whitelist_rules(entries):
    rules, domains = [], []
    for entry in entries:
        if str(entry).startswith('/'):
            path = app_entry(entry)
            if path is not None:
                rules.append(process_rule(path))
            continue
        if '/' not in str(entry) and ('*' in str(entry) or '?' in str(entry)):
            # 内核的按域名 DNS 策略不支持半截通配符，这类条目只决定路由，解析沿用默认 DNS。
            pattern = whitelist_entry(entry)
            if pattern is not None:
                rules.append('DOMAIN-WILDCARD,' + pattern + ',DIRECT')
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            # 保存时已规范化；这里再过一遍，手改的设置文件也不会产生无效规则。
            entry = whitelist_entry(entry)
            if entry is None or '/' in entry or ':' in entry:
                continue
            rules.append('DOMAIN-SUFFIX,' + entry + ',DIRECT')
            domains.append(entry)
            continue
        rules.append(('IP-CIDR,' if network.version == 4 else 'IP-CIDR6,') + str(network) + ',DIRECT,no-resolve')
    return list(dict.fromkeys(rules))[:WHITELIST_LIMIT], list(dict.fromkeys(domains))

def relay_only_target(value: str) -> str:
    """将单行输入规范化为域名、IPv4 或对齐网段，错误提示不回显原始网址。

    :param value: 已去除首尾空白的单行原始输入。
    :return: 规范化后的域名、单个 IPv4 或 IPv4 CIDR。
    """
    if len(value) > 2048:
        raise ValueError('单条不能超过 2048 个字符')

    # 拒绝行内空白，避免 urlsplit 删除制表符拼接脏域名或截断空格后的第二个目标。
    if any(char.isspace() for char in value):
        raise ValueError('每行只能填写一个目标，不能包含空格或制表符')

    # 只从显式网址中提取主机，掩码有误的裸网段不能退化成单个 IP。
    if value.lower().startswith(('http://', 'https://')):
        try:
            url = urllib.parse.urlsplit(value)
            value = url.hostname or ''
            if url.port == 0:
                raise ValueError()
        except ValueError:
            raise ValueError('网址无效') from None

    if '/' in value or IPV4_LITERAL_PATTERN.fullmatch(value):
        try:
            if '/' in value and not value.partition('/')[2].isdigit():
                raise ValueError()
            network = ipaddress.IPv4Network(value, strict=True)
        except ValueError:
            raise ValueError('请填写有效的 IPv4 或对齐的 IPv4 网段') from None
        if not network.prefixlen:
            raise ValueError('不支持 /0 网段')

        # 系统路径和代理端口均需通过默认出口检测，不能把中转 IP 当作静态 IP。
        for address in VERIFY_IPV4:
            if address in network:
                raise ValueError(f'不能覆盖出口检测地址 {address}')
        return str(network.network_address) if network.prefixlen == 32 else str(network)

    try:
        domain = value.removeprefix('*.').removesuffix('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        raise ValueError('域名无效') from None
    if not DOMAIN_PATTERN.fullmatch(domain) or IPV4_LITERAL_PATTERN.fullmatch(domain):
        raise ValueError('请填写域名、IPv4 或 IPv4 网段')

    for host in VERIFY_HOSTS:
        if host == domain or host.endswith('.' + domain):
            raise ValueError(f'不能覆盖出口检测域名 {host}')
    return domain

def normalize_relay_only_targets(text: str) -> list[str]:
    """校验多行原文，返回按首次出现顺序去重的仅中转目标列表。"""
    if not isinstance(text, str) or len(text.encode('utf-8')) > RELAY_ONLY_TEXT_LIMIT:
        raise ValueError('仅走中转名单需为不超过 64 KiB 的文本。')

    # 保留空行占用的行号，报错时可直接定位粘贴内容，整份通过后才交给保存流程。
    targets = {}
    for number, line in enumerate(text.splitlines(), 1):
        value = line.strip()
        if not value:
            continue

        try:
            targets[relay_only_target(value)] = None
        except ValueError as error:
            raise ValueError(f'第 {number} 行：{error}。') from None
        if len(targets) > RELAY_ONLY_TARGET_LIMIT:
            raise ValueError(f'第 {number} 行：仅走中转名单最多 {RELAY_ONLY_TARGET_LIMIT} 条。')

    return list(targets)

def relay_only_target_rules(targets: list[str]) -> list[str]:
    """将已规范化的目标列表转成静态出口兜底规则前的仅中转规则段。"""
    domains, networks = [], []
    for target in targets:
        if '/' in target or IPV4_LITERAL_PATTERN.fullmatch(target):
            cidr = target if '/' in target else target + '/32'
            networks.append(f'IP-CIDR,{cidr},{RELAY_NAME},no-resolve')
            continue

        domains.append(f'DOMAIN-SUFFIX,{target},{RELAY_NAME}')

    # GEOIP 可能已解析过域名。先让未命中的域名走静态出口，避免共享 IP 的站点误入网段规则。
    if networks:
        domains.append(RELAY_ONLY_DOMAIN_GUARD)
        domains.extend(networks)

    return domains

def base_rules(rules):
    """从内核规则列表中剔除网关、直连及仅中转名单，返回用于识别模式的基础规则列表。

    :param rules: 生成后的分流规则列表。
    :return: 保留固定局域网前缀及模式尾部的字符串列表。
    """
    custom_prefixes = ('DOMAIN,', 'DOMAIN-SUFFIX,', 'IP-CIDR,', 'IP-CIDR6,', 'PROCESS-PATH-REGEX,', 'DOMAIN-WILDCARD,')

    return rules[:WHITELIST_INDEX] + [rule for rule in rules[WHITELIST_INDEX:]
                                      if not rule.startswith(custom_prefixes) or rule == 'IP-CIDR6,::/0,REJECT,no-resolve']


def generate_config(config, profile, relay, preferences, auto_pool=None, route_exclude=None):
    """生成受限内核配置。预热和离线保存均不解析网关。

    :param config: 订阅节点字典。
    :param profile: 静态出口字典，仅中转模式传 None。
    :param relay: 选定节点名称或自动模式标识。
    :param preferences: 用户设置字典。
    :param auto_pool: 可选的自动中转池字典。
    :param route_exclude: 保存弹窗时传入已校验的 RouteExclusions 草稿。
    :return: 供内核校验和服务重建的配置字典。
    """
    token = preferences.get('controller_secret')
    if not token:
        raise RuntimeError('控制接口尚未初始化。')

    if relay == AUTO_RELAY:
        pool = auto_pool
        if pool is None:
            pool = build_auto_pool(preferences.get('current_subscription_uid', ''))

        proxies = copy.deepcopy(pool['proxies']) + ([static_proxy(profile)] if profile else [])
        proxy_groups = copy.deepcopy(pool['proxy_groups'])
    else:
        filtered = filtered_subscription(config)

        # 可选性只决定中转组成员，内核仍需完整的订阅代理清单。
        if (is_reserved_relay_name(relay) or not any(node['name'] == relay for node in filtered['proxies'])
                or _is_info_node(relay)):
            raise ValueError('所选中转节点已不在订阅中，请刷新并重新选择。')

        proxies = numeric_ports(copy.deepcopy(filtered['proxies'])) + ([static_proxy(profile)] if profile else [])
        proxy_groups = [{'name': RELAY_NAME, 'type': 'select', 'proxies': [relay]}]

    # 只在使用静态 IP 时生效；仅中转模式不受此开关影响。
    global_static = bool(profile) and bool(preferences.get('global_static'))
    rules = (GLOBAL_STATIC_RULES[:] if global_static else RULES[:]) if profile else RELAY_ONLY_RULES[:]
    direct, domains = whitelist_rules(preferences.get('direct_whitelist') or [])
    exclusions = route_exclude or load_route_exclude_strict()

    # 网关只匹配完整主机名，服务按这些规则重建 DNS 例外，不扩大普通直连白名单的范围。
    gateways = exclusions.gateways
    rules[WHITELIST_INDEX:WHITELIST_INDEX] = ['DOMAIN,' + host + ',DIRECT' for host in gateways] + direct

    # 保留国内直连和协议拒绝的优先级，末条 MATCH 仍标识默认出口。
    if profile and preferences.get('relay_only_targets'):
        rules[-1:-1] = relay_only_target_rules(preferences['relay_only_targets'])

    # 白名单域名用国内 DNS 直连解析，解析结果与本机网络匹配。
    policy = {} if global_static else {'geosite:cn': [DOMESTIC_DOH]}
    policy.update({'+.' + domain: [DOMESTIC_DOH] for domain in domains})
    policy.update({host: [DOMESTIC_DOH] for host in gateways})

    return {'mixed-port': MIXED_PORT, 'allow-lan': False, 'bind-address': '127.0.0.1',
            'secret': token,
            # 只有白名单含应用时才按连接查找进程，其余情况不增加开销。
            'mode': 'rule', 'ipv6': False, 'log-level': 'warning',
            'find-process-mode': 'strict' if any(rule.startswith('PROCESS-') for rule in direct) else 'off',
            'tcp-concurrent': True, 'unified-delay': True,
            'geodata-mode': False, 'geo-auto-update': False,
            'profile': {'store-selected': False, 'store-fake-ip': False},
            'tun': {'enable': True, 'device': 'utun78', 'stack': 'mixed', 'auto-route': True,
                    'auto-detect-interface': True, 'strict-route': True,
                    'dns-mode': 'native', 'dns-hijack': ['any:53', 'tcp://any:53'],
                    'route-exclude-address': exclusions.effective},
            'dns': {'enable': True, 'listen': '127.0.0.1:17895', 'ipv6': False,
                    'enhanced-mode': 'fake-ip', 'fake-ip-range': '198.18.0.1/16',
                    'fake-ip-filter': ['*.lan', '*.local', 'localhost'] + gateways, 'respect-rules': True,
                    'default-nameserver': ['223.5.5.5'],
                    'nameserver': ['https://1.1.1.1/dns-query'],
                    'proxy-server-nameserver': [DOMESTIC_DOH],
                    **({'nameserver-policy': policy} if policy else {})},
            'proxies': proxies,
            'proxy-groups': proxy_groups,
            'rules': rules}


def chosen_profile(profile_id):
    """空 ID 表示不使用静态 IP（仅中转节点）；指定了但已不在库中时报错，避免静默改成直连节点。"""
    if not profile_id:
        return None
    profile = next((entry for entry in profiles() if entry['id'] == profile_id), None)
    if profile is None:
        raise ValueError('所选静态 IP 已不在库中，请重新选择，或取消选择以仅使用中转节点。')
    return profile


DIAGNOSTICS_MAX_BYTES = 128 * 1024
DIAGNOSTICS_LOCK = threading.Lock()
# 首波用 IP 直连的 Cloudflare trace（证书含 IP，仍严格校验 TLS）：规则匹配无需先经代理链路解析域名，
# 省去冷启动时一整轮 DoH 往返；第二波换用其他服务商，避免单一服务商不可用时检测失败。
VERIFY_ENDPOINTS = (('1.1.1.1', '/cdn-cgi/trace'), ('1.0.0.1', '/cdn-cgi/trace'),
                    ('api.ipify.org', ''), ('icanhazip.com', ''))
VERIFY_HOSTS = tuple(host for host, _ in VERIFY_ENDPOINTS)
VERIFY_IPV4 = tuple(ipaddress.IPv4Address(host) for host in VERIFY_HOSTS if IPV4_LITERAL_PATTERN.fullmatch(host))
VERIFY_WAVE_SIZE = 2
VERIFY_TOTAL_SECONDS = 40.0
VERIFY_ATTEMPT_SECONDS = 12.0
VERIFY_MAX_ATTEMPTS = 4
SYSTEM_VERIFY_TOTAL_SECONDS = 25.0
SYSTEM_VERIFY_ATTEMPT_SECONDS = 10.0
SYSTEM_VERIFY_MAX_ATTEMPTS = 4
SYSTEM_WEB_HOST = 'www.google.com'
SYSTEM_DNS_HOST = 'google.com'
SYSTEM_DNS_SECONDS = 3.0
FAKE_IP_NETWORK = ipaddress.ip_network('198.18.0.0/16')
# 经中转与静态出口的单次 HTTPS 常见 1.5–5.5 秒；超过此时限仍无结论时提前发起下一波，旧请求继续竞速。
VERIFY_HEDGE_SECONDS = 4.0


# 进程级取消：本进程的后台任务（deferred_checks 与 silent_verify）已被新的网络操作取代，在途 curl 立即回收且不再写诊断。
CANCEL_PROBES = threading.Event()
DEFERRED_LOCK_FILE = 'deferred-checks.lock'
DEFERRED_CANCEL_FILE = 'deferred-checks.cancel'
SILENT_VERIFY_LOCK_FILE = 'silent-verify.lock'
SILENT_VERIFY_CANCEL_FILE = 'silent-verify.cancel'
# 会重启内核、重载配置或停止 TUN 的操作；开始前必须先中止 deferred_checks、silent_verify 与在途测速。
NETWORK_OPS = (
    'start', 'switch', 'stop', 'restore', 'select_subscription',
    'update_subscription', 'set_global_static', 'set_whitelist', 'set_route_exclude',
)
NODE_DELAY_LOCK_FILE = 'node-delays.lock'
NODE_DELAY_CACHE_LOCK_FILE = 'node-delays-cache.lock'
NODE_DELAY_CANCEL_FILE = 'node-delays.cancel'
# 不占操作锁、可被网络操作中止的后台任务：(锁文件, 取消标记, 已在运行时的提示, 被中止时的提示)。
BACKGROUND_OPS = {
    'deferred_checks': (DEFERRED_LOCK_FILE, DEFERRED_CANCEL_FILE,
                        '上一次连接后检测仍在进行，已跳过本次。', '连接后检测已被新的网络操作取消。'),
    'silent_verify': (SILENT_VERIFY_LOCK_FILE, SILENT_VERIFY_CANCEL_FILE,
                      '自动连接检测正在进行，已跳过本次。', '自动连接检测已被新的网络操作取消。'),
    'node_delays': (NODE_DELAY_LOCK_FILE, NODE_DELAY_CANCEL_FILE,
                    '节点测速正在进行，请稍后。', '节点测速已被新的网络操作中止。'),
}


def record_verification(attempt, host, code, elapsed, result, category, http_status=0, phase='exit_verification'):
    # 被取代的检测看到的是正在切换的路由，结果不代表线路状态，不能留下误导性的记录。
    if CANCEL_PROBES.is_set():
        return
    # 三条实时检测并行完成；必须锁住整个读改写过程，不能只锁最后的替换。
    with DIAGNOSTICS_LOCK:
        _record_verification(attempt, host, code, elapsed, result, category, http_status, phase)


def _record_verification(attempt, host, code, elapsed, result, category, http_status=0, phase='exit_verification'):
    # 仅记录固定诊断字段，不接受 URL、异常原文、响应正文、IP 账号或配置。
    phases = ('exit_verification', 'system_exit_verification', 'system_web_verification', 'system_dns_verification')
    record = {'time': now(), 'phase': phase if phase in phases else 'unknown', 'attempt': int(attempt),
              'host': host if host in VERIFY_HOSTS + (SYSTEM_WEB_HOST, SYSTEM_DNS_HOST) else 'unknown', 'code': int(code),
              'elapsed': round(max(0.0, elapsed), 3), 'result': result,
              'category': category, 'http_status': int(http_status)}
    try:
        path = DATA / 'diagnostics.jsonl'
        previous = b''
        truncated = False
        if path.exists():
            with path.open('rb') as stream:
                length = stream.seek(0, 2)
                truncated = length > DIAGNOSTICS_MAX_BYTES
                stream.seek(max(0, length - DIAGNOSTICS_MAX_BYTES))
                previous = stream.read(DIAGNOSTICS_MAX_BYTES)
        encoded = json.dumps(record, ensure_ascii=False).encode('utf-8') + b'\n'
        lines = previous.splitlines(keepends=True)
        if truncated and lines:
            lines.pop(0)
        while lines and sum(map(len, lines)) + len(encoded) > DIAGNOSTICS_MAX_BYTES:
            lines.pop(0)
        write(path, (b''.join(lines) + encoded).decode('utf-8', errors='ignore'))
    except (OSError, ValueError):
        # 日志写入失败不能改变出口检测结果。
        pass


def verification_failure(code, http_status):
    if code == 7:
        return 'local_proxy', '本地代理端口无法连接，请确认独立网络服务仍在运行。', False
    if code in (60, 51, 58, 77, 83, 90, 91):
        return 'certificate', '查询服务的 TLS 证书校验失败，已停止检测且未跳过证书校验。', False
    if code == 28:
        return 'timeout', '连接超时，中转线路或查询服务尚未响应。', True
    if code in (35, 52, 55, 56):
        return 'tls_interrupted', '代理链路的 TLS 连接中断，可能是中转或静态代理连接被关闭。', True
    if code == 22 or http_status >= 300:
        return 'query_http', '公网 IP 查询服务返回 HTTP ' + str(http_status or '错误') + '。', http_status == 429 or http_status >= 500
    if code in (5, 6):
        return 'dns', '查询域名解析失败，请检查代理链路 DNS。', True
    if code == 63:
        return 'invalid_ip', '公网 IP 查询服务返回的数据超出预期。', True
    return 'connection', '无法完成公网出口检测（连接错误 ' + str(code) + '）。', False


class ProbeCancelled(Exception):
    """同轮另一个查询已完成；主动取消不代表线路故障。"""


def stop_probe_process(process):
    """只回收本次创建的 curl，不留下读取旧路由的在途进程。"""
    if process.poll() is None:
        process.terminate()
    try:
        return process.communicate(timeout=0.25)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate()


def run_probe(args, *, timeout, env=None, cancelled=None):
    """可单独 mock 的 curl 边界；IP 竞速支持取消，Google 保留普通有界调用。"""
    if cancelled is None:
        return subprocess.run(args, text=True, encoding='utf-8', errors='replace',
                              capture_output=True, timeout=timeout, env=env)
    if cancelled.is_set() or CANCEL_PROBES.is_set():
        raise ProbeCancelled()
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(args, text=True, encoding='utf-8', errors='replace',
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        while True:
            # 已完成的响应必须交给上层判定，不能被稍后的取消掩盖证书或出口错误。
            if process.poll() is not None:
                stdout, stderr = process.communicate()
                return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
            if cancelled.is_set() or CANCEL_PROBES.is_set():
                stdout, stderr = stop_probe_process(process)
                if process.returncode is not None and process.returncode >= 0:
                    return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
                raise ProbeCancelled()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                stop_probe_process(process)
                raise subprocess.TimeoutExpired(args, timeout)
            try:
                stdout, stderr = process.communicate(timeout=min(0.05, remaining))
                return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                continue
    finally:
        if process.poll() is None:
            stop_probe_process(process)


def response_ip(body):
    """纯文本站点直接返回 IP；Cloudflare trace 为 key=value 行，只取 ip 字段。结果仍需通过 IP 校验。"""
    fields = dict(line.partition('=')[::2] for line in body.splitlines() if '=' in line)
    return (fields['ip'] if 'ip' in fields else body).strip()


def query_ip_attempt(host, attempt, deadline, attempt_seconds, phase, port, expected, cancelled, path=''):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return {'retry': True, 'reason': '检测总时限已到。'}
    budget = min(attempt_seconds, remaining)
    system = phase == 'system_exit_verification'
    environment = ({key: value for key, value in os.environ.items()
                    if key.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')}
                   if system else None)
    # 两种路径均禁用 .curlrc 并严格校验 HTTPS，系统路径还移除所有环境代理。
    args = ['/usr/bin/curl', '-q', '--silent', '--show-error']
    if not system:
        args.append('--fail')
    args += ['--noproxy', '*' if system else '', '--proxy', '' if system else 'http://127.0.0.1:' + str(port),
             # 握手经过中转与静态出口，冷启动常超过 5 秒；连接阶段可使用整个单次预算，避免掐断后重来。
             '--proto', '=https', '--connect-timeout', str(budget),
             '--max-time', str(budget), '--max-filesize', '1024',
             '--write-out', '\n%{http_code}', 'https://' + host + path]
    started = time.monotonic()
    try:
        completed = run_probe(args, timeout=budget, env=environment, cancelled=cancelled)
        code = completed.returncode
        body, separator, http_text = completed.stdout.rpartition('\n')
        http_status = int(http_text) if separator and http_text.isdigit() else 0
    except ProbeCancelled:
        return {'cancelled': True}
    except subprocess.TimeoutExpired:
        code, http_status, body = 28, 0, ''
    except OSError:
        record_verification(attempt, host, -1, time.monotonic() - started, 'failure', 'local_component', phase=phase)
        raise RuntimeError(('系统路径' if system else '公网出口') + '验证失败：本机 curl 组件不可用。') from None
    elapsed = time.monotonic() - started
    if code == 0 and 200 <= http_status < 300:
        try:
            address = str(ipaddress.ip_address(response_ip(body)))
        except ValueError:
            category, reason, retry = 'invalid_ip', ('系统路径 IP' if system else '公网 IP') + ' 查询服务未返回合法 IP 地址。', True
        else:
            if expected and address != expected:
                record_verification(attempt, host, code, elapsed, 'failure', 'exit_mismatch', http_status, phase)
                return {'retry': False, 'reason': '系统 TUN 公网出口与预期静态 IP 不一致。'}
            record_verification(attempt, host, code, elapsed, 'success', 'ok', http_status, phase)
            return {'ip': address}
    else:
        category, reason, retry = (system_verification_failure if system else verification_failure)(code, http_status)
    record_verification(attempt, host, code, elapsed, 'failure', category, http_status, phase)
    return {'retry': retry, 'reason': reason}


def hedged_probes(probe, count, wave, deadline, decisive):
    """按波次发起检测：本波全部失败或超过对冲时限仍无结论时发起下一波，旧请求继续竞速。

    出现决定性结果后取消其余请求；返回全部已发起检测的结果（按发起顺序）。"""
    cancelled = threading.Event()
    futures = []
    # 退出上下文会等待全部线程与其 curl 清理完成，随后才能提交或回滚网络。
    with concurrent.futures.ThreadPoolExecutor(max_workers=count) as executor:
        pending = set()
        # 对冲只决定何时多发请求，用真实流逝时间；检测截止仍以 monotonic 共享时限为准。
        hedge_at = 0.0
        try:
            while True:
                more = len(futures) < count and deadline - time.monotonic() > 0
                if more and (not pending or time.perf_counter() >= hedge_at):
                    batch = [executor.submit(probe, len(futures) + index + 1, cancelled)
                             for index in range(min(wave, count - len(futures)))]
                    futures += batch
                    pending.update(batch)
                    hedge_at = time.perf_counter() + VERIFY_HEDGE_SECONDS
                    more = len(futures) < count
                if not pending:
                    break
                timeout = max(0.0, hedge_at - time.perf_counter()) if more else None
                done, pending = concurrent.futures.wait(
                    pending, timeout=timeout, return_when=concurrent.futures.FIRST_COMPLETED)
                if any(decisive(future.result()) for future in done):
                    break
                remaining = deadline - time.monotonic()
                if done and not pending and len(futures) < count and remaining > 0:
                    time.sleep(min(0.15, remaining))
        finally:
            cancelled.set()
    return [future.result() for future in futures]


def verify_ip_race(deadline, attempt_seconds, max_attempts, phase, port=MIXED_PORT, expected=''):
    """每波两站同时查询并按波次对冲；成功后取消慢站，并检查所有已完成响应的致命错误。"""
    prefix = '系统路径验证失败：' if phase == 'system_exit_verification' else '公网出口验证失败：'

    def probe(attempt, cancelled):
        host, path = VERIFY_ENDPOINTS[(attempt - 1) % len(VERIFY_ENDPOINTS)]
        return query_ip_attempt(host, attempt, deadline, attempt_seconds, phase, port, expected, cancelled, path)

    results = hedged_probes(probe, max_attempts, VERIFY_WAVE_SIZE, deadline,
                            lambda result: bool(result.get('ip')) or result.get('retry') is False)
    # 不只看最快响应：取消时已经完成的证书失败、出口不符仍然必须判失败。
    fatal = next((result for result in results if result.get('retry') is False), None)
    if fatal:
        raise RuntimeError(prefix + fatal['reason'])
    addresses = {result['ip'] for result in results if result.get('ip')}
    if len(addresses) > 1:
        raise RuntimeError(prefix + '公网 IP 查询服务返回的出口不一致。')
    if addresses:
        return addresses.pop()
    failures = [result for result in results if result.get('reason')]
    raise RuntimeError(prefix + (failures[-1]['reason'] if failures else '检测总时限已到。')) from None


def verify_exit(port=MIXED_PORT):
    try:
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError('本地代理端口不合法。') from None
    return verify_ip_race(time.monotonic() + VERIFY_TOTAL_SECONDS, VERIFY_ATTEMPT_SECONDS,
                          VERIFY_MAX_ATTEMPTS, 'exit_verification', port=port)


def system_verification_failure(code, http_status):
    if code in (5, 6):
        return 'dns', '系统 DNS 无法解析检测域名，请检查 TUN 的 DNS 接管。', True
    if code == 7:
        return 'connection', '系统 TUN 路径无法连接检测网站。', True
    if code == 28:
        return 'timeout', '系统 TUN 路径连接超时，DNS 解析或后续连接尚未完成。', True
    if code in (35, 52, 55, 56):
        return 'tls_interrupted', '系统 TUN 路径的 TLS 连接中断，请检查 DNS 与路由。', True
    return verification_failure(code, http_status)


def query_web_attempt(attempt, deadline, phase, environment, cancelled):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return {'retry': True, 'reason': '系统路径检测总时限已到。'}
    budget = min(SYSTEM_VERIFY_ATTEMPT_SECONDS, remaining)
    host = SYSTEM_WEB_HOST
    url = 'https://' + host + '/generate_204'
    # 禁用 .curlrc、环境变量与显式代理，保留系统 DNS 解析和 TUN 路由。
    # 不使用 --fail：HTTP 拒绝/限流说明 TLS 已完成，不能误报为链路故障。
    args = ['/usr/bin/curl', '-q', '--silent', '--show-error',
            '--noproxy', '*', '--proxy', '', '--proto', '=https',
            '--connect-timeout', str(budget), '--max-time', str(budget),
            '--write-out', '\n%{http_code}']
    args += ['--output', os.devnull]
    args.append(url)
    started = time.monotonic()
    try:
        completed = run_probe(args, timeout=budget, env=environment, cancelled=cancelled)
        code = completed.returncode
        body, separator, http_text = completed.stdout.rpartition('\n')
        http_status = int(http_text) if separator and http_text.isdigit() else 0
    except ProbeCancelled:
        return {'cancelled': True}
    except subprocess.TimeoutExpired:
        code, http_status, body = 28, 0, ''
    except OSError:
        record_verification(attempt, host, -1, time.monotonic() - started,
                            'failure', 'local_component', phase=phase)
        raise RuntimeError('系统路径验证失败：本机 curl 组件不可用。') from None
    elapsed = time.monotonic() - started
    if code == 0 and 200 <= http_status <= 599:
        warning = '' if http_status in (200, 204) else (
            'Google 已完成 HTTPS 连接，但返回 HTTP ' + str(http_status) +
            '（网站限制或服务响应，不代表 DNS/TUN 链路中断）。')
        record_verification(attempt, host, code, elapsed, 'warning' if warning else 'success',
                            'site_http' if warning else 'ok', http_status, phase)
        return {'warning': warning, 'http_status': http_status}
    category, reason, retry = system_verification_failure(code, http_status)
    record_verification(attempt, host, code, elapsed, 'failure', category, http_status, phase)
    return {'retry': retry, 'reason': reason}


def verify_system_phase(phase, expected, deadline):
    """执行一个系统路径检测；两个阶段共享同一个绝对截止时间。"""
    if phase == 'system_exit_verification':
        return {'ip': verify_ip_race(deadline, SYSTEM_VERIFY_ATTEMPT_SECONDS, SYSTEM_VERIFY_MAX_ATTEMPTS,
                                     phase, expected=expected)}
    environment = {key: value for key, value in os.environ.items()
                   if key.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')}
    results = hedged_probes(lambda attempt, cancelled: query_web_attempt(attempt, deadline, phase, environment, cancelled),
                            2, 1, deadline, lambda result: 'http_status' in result or result.get('retry') is False)
    # 与 IP 竞速一致：已完成的证书等致命错误不能被另一次成功掩盖。
    fatal = next((result for result in results if result.get('retry') is False), None)
    if fatal:
        raise RuntimeError('系统路径验证失败：' + fatal['reason']) from None
    success = next((result for result in results if 'http_status' in result), None)
    if success:
        return success
    failures = [result for result in results if result.get('reason')]
    raise RuntimeError('系统路径验证失败：' + (failures[-1]['reason'] if failures else '系统路径检测总时限已到。')) from None


def resolve_system_dns(name):
    """可单独 mock 的系统解析器边界；与浏览器一样经 macOS 解析配置查询。"""
    return {item[4][0] for item in socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)}


def verify_system_dns(deadline):
    """查询一次性随机子域：TUN DNS 接管生效时立即得到本内核的 fake-ip，不需要经代理链路往返。

    随机名称不会命中系统缓存；接管失效时查询落到局域网 DNS，得不到 fake-ip 即判失败。"""
    phase = 'system_dns_verification'
    reason = '系统 DNS 无法解析检测域名，请检查 TUN 的 DNS 接管。'
    for attempt in range(1, 4):
        budget = min(SYSTEM_DNS_SECONDS, deadline - time.monotonic())
        if budget <= 0:
            break
        name = 'se-' + secrets.token_hex(8) + '.' + SYSTEM_DNS_HOST
        outcome = {}

        def resolve():
            try:
                outcome['addresses'] = resolve_system_dns(name)
            except (OSError, UnicodeError):
                outcome['addresses'] = None
        started = time.monotonic()
        # 守护线程：系统解析器卡住时不阻止短生命周期的后端进程退出。
        worker = threading.Thread(target=resolve, daemon=True)
        worker.start()
        worker.join(budget)
        elapsed = time.monotonic() - started
        addresses = outcome.get('addresses')
        if not addresses:
            code, category = (28, 'timeout') if worker.is_alive() else (6, 'dns')
            reason = '系统 DNS 无法解析检测域名，请检查 TUN 的 DNS 接管。'
        elif all(ipaddress.ip_address(address) in FAKE_IP_NETWORK for address in addresses):
            record_verification(attempt, SYSTEM_DNS_HOST, 0, elapsed, 'success', 'ok', phase=phase)
            return {}
        else:
            code, category = 0, 'dns_bypass'
            reason = '系统 DNS 未经过本应用的 TUN 解析，浏览器可能绕过静态出口。'
        record_verification(attempt, SYSTEM_DNS_HOST, code, elapsed, 'failure', category, phase=phase)
        # 内核注册临时解析器与路由就绪之间可能有极短间隔，短暂等待后用新名称重查。
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.2, remaining))
    raise RuntimeError('系统路径验证失败：' + reason) from None


def verify_system_network(expected, web=True):
    """按默认时限校验预期出口和 DNS。

    :param expected: 预期出口 IP，留空时只检查连通性。
    :param web: 是否同时检测 HTTPS 网页。
    :return: 实测 IP 和可选的网页检测结果。
    """
    return verify_system_network_until(expected, time.monotonic() + SYSTEM_VERIFY_TOTAL_SECONDS, web)


def verify_connection(expected='', deferred=False, *, deadline=None):
    """验证当前连接，返回实测 IP 与系统路径检测结果。

    :param expected: 可选的预期静态 IP。
    :param deferred: 连接事务只核实 TUN 和 DNS，代理端口与网页由后台补检。
    :param deadline: 自动连接重验时共用的单调时钟截止时间。
    """
    if expected:
        try:
            expected = str(ipaddress.ip_address(expected))
        except ValueError:
            raise ValueError('系统路径检测缺少合法的预期出口 IP。') from None

    if deferred:
        # 仅由自动连接提供共享截止时间，手动连接沿用默认时限。
        if deadline is None:
            system_result = verify_system_network(expected, web=False)
        else:
            system_result = verify_system_network_until(expected, deadline, web=False)

        actual = system_result.get('ip')
        if not actual or (expected and actual != expected):
            raise RuntimeError('系统路径验证失败：系统 TUN 公网出口与预期静态 IP 不一致。')
        return actual, system_result

    # 显式代理与系统 TUN 路径互不依赖；未填写预期出口时也并行执行，事后要求两条路径一致。
    # 任一 future 失败时也必须等待其它检测退出，再允许调用方回滚网络。
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        exit_check = executor.submit(verify_exit)
        system_check = executor.submit(verify_system_network, expected, web=True)
        actual = exit_check.result()
        if expected and actual != expected:
            raise RuntimeError('实际公网出口与预期静态 IP 不一致。')
        system_result = system_check.result()
    if system_result.get('ip') != actual:
        raise RuntimeError('系统路径验证失败：系统 TUN 公网出口与预期静态 IP 不一致。')
    return actual, system_result


def verify_system_network_until(expected, deadline, web=False):
    """在指定截止时间内并行检测系统网络，返回出口 IP 与可选网页检测结果。

    :param expected: 可选的预期静态 IP。
    :param deadline: 所有检测共用的单调时钟截止时间。
    :param web: 是否同时检测 HTTPS 网页。
    """
    if expected:
        try:
            expected = str(ipaddress.ip_address(expected))
        except ValueError:
            raise ValueError('系统路径检测缺少合法的预期出口 IP。') from None

    if deadline <= time.monotonic():
        raise RuntimeError('系统路径验证失败：检测总时限已到。')

    # 退出上下文会等待所有在途请求结束，避免回滚期间仍探测旧路由。
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        exit_check = executor.submit(verify_system_phase, 'system_exit_verification', expected, deadline)
        dns_check = executor.submit(verify_system_dns, deadline)
        web_check = executor.submit(verify_system_phase, 'system_web_verification', expected, deadline) if web else None
        exit_result = exit_check.result()
        dns_check.result()
        web_result = web_check.result() if web_check else {}

    return {**exit_result, **web_result}


def await_core(config, timeout=15):
    deadline = time.monotonic() + timeout
    desired_relay = config['proxy-groups'][0]['proxies'][0]
    while time.monotonic() < deadline:
        try:
            live = api('/configs', timeout=2)
            nodes = api('/proxies', timeout=2).get('proxies', {})
            if (live.get('mode') == 'rule' and live.get('tun', {}).get('enable') and
                    (EXIT_NAME in nodes or config['rules'][-1] == 'MATCH,' + RELAY_NAME) and
                    nodes.get(RELAY_NAME, {}).get('now') == desired_relay):
                return
        except (RuntimeError, ValueError):
            pass
        time.sleep(0.2)
    raise RuntimeError('独立内核没有按期进入预期的 TUN 和中转状态。')


def await_core_auto(config, applied_state=None, wait_for_selection=True, structure_timeout=15.0, probe_timeout=AUTO_PROBE_TIMEOUT_SECONDS):
    """检查自动配置的内核结构，返回应用状态或已确认选点的摘要。

    :param config: 待生效的自动配置。
    :param applied_state: 服务加载配置后的状态。
    :param wait_for_selection: 内部回滚只检查结构，正常启动还要等待选点。
    :param structure_timeout: 结构检查的秒数上限。
    :param probe_timeout: 首轮选点的秒数上限。
    """
    relay_only = config['rules'][-1] == 'MATCH,' + RELAY_NAME
    expected_match = RELAY_NAME if relay_only else EXIT_NAME
    struct_deadline = time.monotonic() + structure_timeout
    structure_ready = False

    while time.monotonic() < struct_deadline:
        try:
            live = api('/configs', timeout=2)
            rules_data = api('/rules', timeout=2)
            rules_list = rules_data.get('rules', []) if isinstance(rules_data, dict) else []
            last_rule = rules_list[-1] if rules_list and isinstance(rules_list[-1], dict) else {}
            nodes = api('/proxies', timeout=2).get('proxies', {})
            exit_matches = (EXIT_NAME in nodes) != relay_only
            if (live.get('mode') == 'rule'
                    and live.get('tun', {}).get('enable') is True
                    and last_rule.get('type') == 'Match'
                    and last_rule.get('proxy') == expected_match
                    and exit_matches
                    and RELAY_NAME in nodes):
                structure_ready = True
                break
        except (RuntimeError, ValueError):
            pass
        time.sleep(0.2)

    if not structure_ready:
        raise RuntimeError('独立内核没有按期进入预期的 TUN 和中转状态。')

    if not wait_for_selection:
        return applied_state or {}

    # 结构检查耗时可能已超过首节点探测，只带代次标识立刻读取一次最新状态，省去首轮空等。
    seed = {'auto_generation': str((applied_state or {}).get('auto_generation') or '')}
    return await_auto_selection(seed, time.monotonic() + probe_timeout)


def await_auto_selection(snap, deadline):
    """等待当前配置选出健康中转，返回已确认的服务摘要。

    :param snap: 首次加载或网络切换时的选点摘要。
    :param deadline: 单调时钟截止时间，网络切换不重置出口验证预算。
    """
    expected_gen = str((snap or {}).get('auto_generation') or '')
    started = time.monotonic()
    while True:
        if snap is None or 'auto_relay_state' not in snap:
            snap = auto_relay_status()

        if not snap.get('running'):
            raise RuntimeError('独立内核已退出，自动选点已中止。')

        current_gen = str(snap.get('auto_generation') or '')
        if expected_gen and current_gen != expected_gen:
            raise RuntimeError('自动选点配置代次已变化，本次连接已中止。')

        relay_state = str(snap.get('auto_relay_state') or '')
        if relay_state in ('ready', 'degraded'):
            return snap

        if relay_state == 'unavailable':
            raise RuntimeError('当前主机场与备用机场均无可用中转节点，已取消连接。')

        # 仅在 probing 期间继续等待；unknown/inactive 等非探测态立即失败回滚，不空耗 110 秒。
        if relay_state != 'probing':
            raise RuntimeError('自动中转探测状态异常，未能确认可用线路，已取消连接。')

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('中转探测未完成，未能按期确认可用中转节点。')

        interval = 0.25 if (time.monotonic() - started) < 3.0 else 0.5
        time.sleep(min(interval, remaining))
        snap = None

def create_backup_directory():
    """为配置事务或停止状态下的网段备份创建独立目录。

    :return: 位于本机 backups 下、按历史备份策略清理的 Path。
    """
    name = datetime.datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8]
    backup = DATA / 'backups' / name
    backup.mkdir(parents=True, mode=0o700)

    return backup

def transaction(config, next_settings, expected='', commit=None, rollback_commit=None, recovering=False,
                route_change=None, restore_generation=None, gateway_private_cidrs=None):
    """应用配置并验证出口，成功返回实测结果，失败恢复原配置。

    :param config: 本次内核配置。
    :param next_settings: 验证成功后保存的设置。
    :param expected: 可选的预期静态 IP。
    :param commit: 提交订阅目录的回调。
    :param rollback_commit: 恢复订阅目录的回调。
    :param recovering: 是否正在恢复上次未完成的配置。
    :param route_change: 可选的 RouteExcludeChange，只有保存网段和恢复其备份时传入。
    :param restore_generation: 手动恢复时，备份对应的网络服务配置代次。
    :param gateway_private_cidrs: 可选的用户显式放行 100.64.0.0/10 网关私网网段列表。
    :return: 包含已验证出口与线路版本的字典。
    """
    if (DATA / 'pending.json').exists() and not recovering:
        raise RuntimeError('上次配置操作尚未完成，请先恢复上次配置或停止独立服务。')

    auto_mode = is_auto_config(config)
    validate_core(config)
    before = known_service_status()
    if auto_mode:
        ensure_auto_relay_supported(before)

    # 静态模式的末两条原为 UDP 拒绝和 MATCH，仅中转目标是两者之间唯一允许的扩展。
    rules = config.get('rules', [])
    if (len(rules) >= 2 and rules[-1] == RULES[-1] and rules[-2] != RULES[-2]
            and RELAY_ONLY_TARGETS_CAPABILITY not in (before.get('capabilities') or [])):
        raise RuntimeError('当前网络服务不支持「仅走中转」名单，请先更新配套网络服务。')

    previous = read_json(DATA / 'active.json', None)
    if before.get('running') and previous is None:
        raise RuntimeError('服务运行状态与本地记录不一致，请先停止独立服务再启动。')

    # 新增和删除最后一个网关都要能撤回。备份只记录服务代次，不允许用户态指定动态 hosts。
    gateway_generation = None
    target_gateways = vpn_gateway_domains(config)
    if target_gateways or (before.get('running') and vpn_gateway_domains(previous)):
        ensure_vpn_gateway_supported(before)
        if before.get('running'):
            gateway_generation = before.get('config_generation')
            if not gateway_generation:
                raise RuntimeError('无法确认网关配置代次，已保留原连接。')
    elif config_has_custom_route_exclude(config):
        ensure_route_exclude_supported(before)

    # 在内核校验和服务查询之后复核编辑基线，避免已知冲突仍触发热重载。
    if route_change is not None:
        route_change.check_current()
        backup_route_bytes = route_change.before
    else:
        backup_route_bytes = read_route_exclude_bytes_bounded(route_exclude_file())

    # 目标配置含网关且调用方未预解析时，直接复用本次待写草稿或已读原字节提取 100.64 网关私网段。
    if target_gateways and gateway_private_cidrs is None:
        source_bytes = route_change.after if route_change is not None else backup_route_bytes
        if source_bytes is None:
            gateway_private_cidrs = []
        else:
            try:
                draft_text = source_bytes.decode('utf-8')
            except UnicodeDecodeError:
                raise ValueError('绕过 TUN 网段配置文件不是有效的 UTF-8 文本，请先修正后再连接。') from None
            gateway_private_cidrs = parse_route_exclude_text(draft_text).gateway_private_cidrs

    backup = create_backup_directory()
    put_json(backup / 'settings.json', settings())
    put_json(backup / 'subscriptions.json', subscriptions())
    if backup_route_bytes is not None:
        write_bytes_atomic(backup / ROUTE_EXCLUDE_FILE, backup_route_bytes)

    put_json(backup / 'info.json', {'running': bool(before.get('running')), 'created_at': now(),
                                    'gateway_generation': gateway_generation,
                                    'has_route_exclude_file': backup_route_bytes is not None})
    if previous is not None:
        put_json(backup / 'active.json', previous)

    # 进程中断后恢复时，只允许撤销本次计划写入的版本。普通切换不涉及网段文件。
    route_revision = None
    if route_change is not None and route_change.before != route_change.after:
        route_revision = route_exclude_revision(route_change.after)

    original_pending = read_json(DATA / 'pending.json', None) if recovering else None
    put_json(DATA / 'pending.json', {'backup': str(backup), 'stage': 'applying', 'created_at': now(),
                                     'route_exclude_revision': route_revision})

    route_written = False
    service_extra = {'gateway_private_cidrs': gateway_private_cidrs} if gateway_private_cidrs else {}
    try:
        # 同一服务仍持有目标快照时精确恢复。跨服务重启的历史备份按新连接处理。
        if gateway_generation and restore_generation and restore_generation in (
                gateway_generation, before.get('rollback_generation')):
            applied = service('restore_runtime', generation=restore_generation)
        elif before.get('running') and route_change and route_change.refresh_gateways:
            applied = service('refresh_gateways', config, **service_extra)
        else:
            applied = service('apply' if before.get('running') else 'start', config, **service_extra)

        verified = {}

        if auto_mode:
            relay_only = is_relay_only_config(config)
            selected = await_core_auto(config, applied_state=applied)

            # 换网或仅中转模式换节点后，重选与重验共用首次验证的截止时间。
            deadline = time.monotonic() + SYSTEM_VERIFY_TOTAL_SECONDS
            while True:
                actual, system_check = verify_connection(expected, deferred=True, deadline=deadline)
                latest = auto_relay_status()
                if auto_exit_matches(latest, selected, relay_only):
                    verified = {key: latest[key] for key in AUTO_VERSION_KEYS}
                    break

                if latest.get('auto_generation') != selected.get('auto_generation'):
                    raise RuntimeError('验证期间自动配置已变化，未能确认稳定出口。')

                selected = await_auto_selection(latest, deadline)
        else:
            await_core(config)
            # 关键路径只等 TUN 出口与 DNS 接管；代理端口与网页连通性由界面在连接后检测并提示。
            actual, system_check = verify_connection(expected, deferred=True)
            if service_supports_network_recovery(applied):
                latest = auto_relay_status()
                if (not service_link_ready(latest, auto_mode=False)
                        or not bool(latest.get('config_generation'))
                        or type(latest.get('network_generation')) is not int
                        or latest.get('config_generation') != applied.get('config_generation')
                        or latest.get('network_generation') != applied.get('network_generation')):
                    raise RuntimeError('验证期间网络或配置已变化，未能确认稳定出口。')
                verified = {
                    'config_generation': str(latest.get('config_generation') or ''),
                    'network_generation': int(latest.get('network_generation') or 0),
                }

        if commit is not None:
            commit()

        if route_change is not None:
            route_written = route_change.apply()

        next_settings = copy.deepcopy(next_settings)
        next_settings['last_verified_ip'] = actual
        next_settings['verified_at'] = now()
        next_settings.pop('timezone_sync_pending_ip', None)

        if auto_mode:
            next_settings.update({'verified_' + key: value for key, value in verified.items()})
        else:
            # 切回手动模式时清理自动模式专属字段，保持手动设置结构洁净。
            next_settings.pop('active_auto_subscriptions', None)
            for key in AUTO_VERSION_KEYS:
                next_settings.pop('verified_' + key, None)
            if 'config_generation' in verified:
                next_settings['verified_config_generation'] = verified['config_generation']
                next_settings['verified_network_generation'] = verified['network_generation']

        put_json(DATA / 'active.json', config)
        put_json(DATA / 'settings.json', next_settings)
        write(DATA / 'last-backup', str(backup))
        (DATA / 'pending.json').unlink(missing_ok=True)
        prune_backups()
        return {
            **verified,
            'ip': actual,
            'verified_at': next_settings['verified_at'],
            'deferred_checks_pending': True,
            'message': '配置已应用，' + ('静态出口' if config['rules'][-1] == 'MATCH,' + EXIT_NAME else '中转出口') + ('（国内也走静态 IP）' if base_rules(config['rules']) == GLOBAL_STATIC_RULES else '') + '、系统 TUN 与 DNS 接管已验证。' + system_check.get('warning', ''),
        }
    except GatewayRejected:
        # 服务确认当前仍为原连接，本地事务尚未提交。保留先前的恢复入口。
        if original_pending is not None:
            put_json(DATA / 'pending.json', original_pending)
        else:
            (DATA / 'pending.json').unlink(missing_ok=True)

        # 这份临时备份未成为恢复入口，连续解析失败也不应累积副本。
        shutil.rmtree(backup, ignore_errors=True)
        raise
    except Exception as error:
        rollback_note = ''
        try:
            if rollback_commit is not None:
                rollback_commit()
            if before.get('running'):
                # DNS 此刻可能不可用或已轮换。网关事务只能恢复原代次，不能拿域名重新生成一份配置。
                if gateway_generation:
                    rb_applied = service('restore_runtime', generation=gateway_generation)
                else:
                    rb_applied = service('apply', previous)

                if is_auto_config(previous):
                    # 内部回滚恢复运行中的旧自动配置时只确认内核/TUN 结构就位，不等待选出健康节点再清理 pending。
                    await_core_auto(previous, applied_state=rb_applied, wait_for_selection=False)
                    rollback_note = '（原自动配置已恢复，后台正在重新探测可用中转。）'
                else:
                    await_core(previous)
            elif known_service_status().get('running'):
                service('stop')

            put_json(DATA / 'settings.json', read_json(backup / 'settings.json', {}))

            # 切换节点、校验失败等未改动文件的操作无需回写。提交后若又有外部编辑，保留新版。
            if route_written:
                try:
                    RouteExcludeChange(route_change.after, route_change.before).apply()
                except ValueError as conflict:
                    rollback_note += '（未覆盖磁盘上的绕过 TUN 配置。%s）' % conflict

            if previous is not None:
                put_json(DATA / 'active.json', previous)
            else:
                (DATA / 'active.json').unlink(missing_ok=True)
            if original_pending is not None:
                put_json(DATA / 'pending.json', original_pending)
            else:
                (DATA / 'pending.json').unlink(missing_ok=True)
        except Exception:
            raise RuntimeError('应用失败且自动恢复未完成，请先停止独立服务。恢复记录保存在本机。') from None
        # 只转交本程序产生的错误；不可回显未知异常中的凭据或完整配置。
        message = str(error) if isinstance(error, (RuntimeError, ValueError)) else '保存配置时发生错误。'
        raise RuntimeError('应用失败，已恢复原配置或停止新启动的服务。' + rollback_note + message) from None


def connection_reply(result):
    """将事务结果与最新状态合并。

    :param result: 配置事务的出口与线路版本。
    :return: 当前线路匹配时保留出口结果，否则只返回最新状态。
    """
    current = status()
    # 保存配置、跟随时区期间仍可能换网，不能让事务的旧版本盖掉新状态。
    if 'auto_generation' in result and not auto_exit_matches(current, result, not current.get('configured_exit')):
        return {**current, 'message': '配置已应用，线路已变化，请重新检测出口。'}

    if ('auto_generation' not in result
            and service_supports_network_recovery(current)
            and 'config_generation' in result
            and (not service_link_ready(current, auto_mode=False)
                 or current.get('config_generation') != result.get('config_generation')
                 or current.get('network_generation') != result.get('network_generation'))):
        return {**current, 'message': '配置已应用，线路已变化，请重新检测出口。'}

    return {**result, **current}


def select_and_apply(uid=None, profile_id=None, relay=None, start=False, global_static=None, whitelist=None,
                     route_change=None, route_exclude_effective=None):
    """按订阅、出口和中转选择保存或应用配置，返回最新状态。

    :param uid: 目标订阅，省略时沿用当前订阅。
    :param profile_id: 静态出口编号，空字符串表示仅中转。
    :param relay: 指定的节点名或自动选择。
    :param start: 是否立即启动连接。
    :param global_static: 可选的国内流量出口开关。
    :param whitelist: 可选的直连白名单。
    :param route_change: 可选的 RouteExcludeChange，保留编辑器打开时的文件基线。
    :param route_exclude_effective: 可选的 RouteExclusions 草稿，包含手动网段和网关域名。
    :return: 当前选择或连接事务完成后的状态字典。
    """
    require_settled()
    preferences = settings(create=True)
    if global_static is not None:
        preferences['global_static'] = bool(global_static)
    if whitelist is not None:
        preferences['direct_whitelist'] = whitelist
    uid = uid or preferences.get('current_subscription_uid')
    item = subscription(uid)
    source = cached(item)
    # None 沿用上次选择；空字符串表示本次明确不使用静态 IP。
    profile_id = preferences.get('selected_profile_id', '') if profile_id is None else profile_id
    profile = chosen_profile(profile_id)
    relay = resolve_relay_choice(uid, source, preferences, explicit_relay=relay)
    if not relay:
        raise ValueError('当前订阅没有可用中转节点，请先更新或切换订阅。')

    preferences['current_subscription_uid'] = uid
    preferences['selected_profile_id'] = profile_id
    preferences['relays'][uid] = relay

    running = False if start else bool(known_service_status().get('running'))
    if not start and running and global_static is not None and not profile:
        # 仅中转模式下开关不改变运行配置，只记住选择，避免无意义的重连与自动池构建。
        put_json(DATA / 'settings.json', preferences)
        return {**status(), 'message': '已记住「国内也走静态 IP」设置；选择静态 IP 后生效。'}

    auto_pool = None
    if relay == AUTO_RELAY:
        auto_pool = build_auto_pool(uid)
        config = generate_config(source, profile, AUTO_RELAY, preferences, auto_pool=auto_pool,
                                 route_exclude=route_exclude_effective)
    else:
        config = generate_config(source, profile, relay, preferences,
                                 route_exclude=route_exclude_effective)

    if not start and not running:
        validate_core(config)
        if route_change is not None:
            route_change.apply()

        put_json(DATA / 'settings.json', preferences)
        return {**status(), 'message': ('已保存静态 IP 和中转选择' if profile else '已保存中转选择（不使用静态 IP）') + '；点击开始连接后生效。'}

    if auto_pool is not None:
        preferences['active_auto_subscriptions'] = auto_pool['subscription_names']

    result = transaction(
        config, preferences, profile.get('expected', '') if profile else '',
        route_change=route_change,
        gateway_private_cidrs=route_exclude_effective.gateway_private_cidrs if route_exclude_effective is not None else None,
    )
    if auto_pool and auto_pool['warnings']:
        result['message'] += ' ' + ' '.join(auto_pool['warnings'][:2])
    if preferences.get('sync_timezone') and result.get('ip'):
        timezone, warning = follow_exit_timezone(result['ip'], result if auto_pool else None)
        result['message'] += warning or ' 系统时区已跟随出口设为 ' + timezone + '。'
    if result.get('ip'):
        reconcile_auto_browser_language_on_verified_ip(result['ip'])

    return connection_reply(result)


def get_route_exclude(ensure_file=False, running=False):
    """读取绕过 TUN 配置文件与当前解析摘要，按需创建带注释模板的文件（不触发 XPC）。

    :param ensure_file: 为真且文件尚不存在时创建默认模板文件。
    :param running: 调用方当前已知的服务运行态，用于本地比对 active.json 计算 pending。
    :return: 带有文件版本和本次模板创建结果的配置状态字典。
    """
    path = route_exclude_file()
    created = ensure_file and not path.exists() and create_route_exclude_template_if_missing(path)

    result = read_route_exclude_state()
    # 创建和回读之间也可能有外部编辑，仅在原文仍为本次模板时更新弹窗版本。
    result['created'] = created and result['revision'] == route_exclude_revision(ROUTE_EXCLUDE_TEMPLATE.encode('utf-8'))
    if running and not result['error']:
        active = read_json(DATA / 'active.json', None)
        result['pending'] = has_pending_route_exclude(active, result['effective_cidrs'], result['gateways'])
    else:
        result['pending'] = False

    return result


def set_route_exclude(text, profile_id=None, relay=None, *, revision, refresh_gateways=False):
    """校验并保存网段和网关。支持网络服务提示变更或用户主动触发重新解析网关地址。

    :param text: 用户提交的配置文件原文（保留 # 注释）。
    :param profile_id: 当前静态出口编号。
    :param relay: 当前中转选择。
    :param revision: 打开弹窗时读取的文件版本字符串。
    :param refresh_gateways: 用户是否显式请求强制重新解析当前网关域名。
    :return: 最新状态字典，固定包含 `reloaded` 布尔标记。
    """
    normalized_text, lines = normalize_route_exclude_text(text)
    exclusions = parse_route_exclude_lines(lines)
    require_settled()

    # 过期的弹窗不能将外部保存、创建或删除的文件当成本次编辑的起点。
    disk_bytes = read_route_exclude_bytes_bounded(route_exclude_file())
    if revision != route_exclude_revision(disk_bytes):
        raise ValueError(ROUTE_EXCLUDE_CONFLICT)

    live_state = service_status()
    supports_exclude = service_supports_route_exclude(live_state)
    can_reload = (live_state.get('state_known') is not False and live_state.get('running')
                  and not live_state.get('service_error'))
    if can_reload and exclusions.gateways:
        ensure_vpn_gateway_supported(live_state)
    elif can_reload and not supports_exclude and exclusions.custom:
        ensure_route_exclude_supported(live_state)

    if refresh_gateways and not exclusions.gateways:
        raise ValueError('当前配置中未填写 VPN 网关域名，无需更新网关地址。')

    if refresh_gateways and not can_reload:
        raise RuntimeError(str(live_state.get('service_error') or '当前未处于可用连接状态，无法更新网关地址。'))

    # 编辑器读入时已把 CRLF 和 CR 转成 LF。只对比编辑内容时统一换行，冲突检测和回滚仍用原始字节。
    draft = normalized_text.encode('utf-8')
    unchanged = disk_bytes is not None and disk_bytes.replace(b'\r\n', b'\n').replace(b'\r', b'\n') == draft
    refresh = bool(exclusions.gateways and (refresh_gateways or (unchanged and live_state.get('vpn_gateway_pending'))))
    change = RouteExcludeChange(disk_bytes, disk_bytes if unchanged else draft, refresh)

    counts = '%d 条网段，%d 个网关' % (len(exclusions.custom), len(exclusions.gateways))
    if can_reload and supports_exclude:
        # 域名没变也可能换了 IP 或调整了 100.64 网关私网段。普通注释编辑仍只写文件。
        active = read_json(DATA / 'active.json', None)
        if refresh or has_pending_route_exclude(
            active, exclusions.effective, exclusions.gateways,
            gateway_private_cidrs=exclusions.gateway_private_cidrs,
            running_private_cidrs=live_state.get('vpn_gateway_private_cidrs'),
        ):
            result = select_and_apply(profile_id=profile_id, relay=relay, route_change=change,
                                      route_exclude_effective=exclusions)
            result['reloaded'] = True
            result['message'] = '绕过 TUN 配置已更新（%s）。' % counts + result.get('message', '')
            return result

    # 离线、服务异常和仅更新注释都走同一条带版本检查的写入路径。
    changed = change.apply()
    needs_upgrade = (exclusions.gateways and VPN_GATEWAY_CAPABILITY not in (live_state.get('capabilities') or [])
                     or not supports_exclude and (exclusions.custom or can_reload))
    if live_state.get('service_status') == 'enabled' and needs_upgrade:
        message = '已保存配置，请更新配套网络服务后重新连接。'
    elif not changed:
        message = '绕过 TUN 配置未变化。'
    elif live_state.get('state_known') is False:
        message = '已保存绕过 TUN 配置，当前无法确认网络服务状态，重新连接后生效。'
    elif not live_state.get('running'):
        message = '已保存绕过 TUN 配置（%s），连接后生效。' % counts
    elif live_state.get('service_error'):
        message = '已保存绕过 TUN 配置，当前网络服务存在异常，恢复后重新连接生效。'
    else:
        message = '已保存绕过 TUN 配置，当前路由无变化。'

    return {**status(live_state), 'reloaded': False, 'message': message}

def set_relay_only_targets(text: str) -> dict:
    """保存多行仅中转目标，按实际运行模式决定仅落盘或热重载。

    :param text: 编辑器提交的多行原始文本。
    :return: 最新状态字典，包含 `reloaded` 标记与提示文案。
    """
    require_settled()
    targets = normalize_relay_only_targets(text)
    preferences = settings()
    if set(targets) == set(preferences.get('relay_only_targets') or []):
        return {**status(), 'reloaded': False, 'message': '仅走中转名单未变化。'}

    # 已确认停止时（含内核异常退出残留的提示）仍允许离线保存；以实际运行配置区分纯中转与静态出口。
    state = known_service_status(allow_stopped_error=True)
    running = state.get('running')
    active = read_json(DATA / 'active.json', None) if running else None
    if running and active is None:
        raise RuntimeError('服务运行状态与本地记录不一致，请先停止独立服务再启动。')

    preferences['relay_only_targets'] = targets
    if not running or is_relay_only_config(active):
        put_json(DATA / 'settings.json', preferences)
        return {**status(state), 'reloaded': False, 'message': '已保存仅走中转名单，下次使用静态 IP 时生效。'}

    # 库中的代理可能已编辑或删除。只替换运行快照中的名单段，保留当前代理、网关和手动路由。
    rules = active['rules']
    start = rules.index('NETWORK,UDP,REJECT') + 1
    rules[start:-1] = relay_only_target_rules(targets)

    # 事务另读磁盘上的原快照用于回滚，按这次连接已核验的 IP 检查默认出口。
    cancel_network_background_jobs()
    applied = transaction(active, preferences, preferences.get('last_verified_ip', ''),
                          gateway_private_cidrs=state.get('vpn_gateway_private_cidrs', []))
    result = connection_reply(applied)
    result['reloaded'] = True
    result['message'] = '已应用到新连接。已有连接会继续使用原出口，如需立即切换，请重连目标应用。' + result['message']
    return result

def set_whitelist(entries, profile_id=None, relay=None):
    """已连接时立即按当前出口重新应用并验证，失败自动恢复原配置与原白名单；未连接时只保存。"""
    whitelist = normalize_whitelist(entries)
    require_settled()
    preferences = settings(create=True)
    unchanged = whitelist == (preferences.get('direct_whitelist') or [])
    if unchanged or not known_service_status().get('running'):
        preferences['direct_whitelist'] = whitelist
        put_json(DATA / 'settings.json', preferences)
        return {**status(), 'message': '已保存直连白名单（%d 条）' % len(whitelist) + ('。' if unchanged else '；连接后生效。')}
    result = select_and_apply(profile_id=profile_id, relay=relay, whitelist=whitelist)
    result['message'] = '直连白名单已更新（%d 条）。' % len(whitelist) + result.get('message', '')
    return result


SERVICE_ROOT = Path('/Library/Application Support/StaticExitManagerService')


def warm_file_cache(paths):
    """顺序读取一遍文件，让系统页缓存在首次连接前就绪；只读、不保留内容，失败忽略。"""
    for path in paths:
        try:
            with open(path, 'rb') as stream:
                while stream.read(4 * 1024 * 1024):
                    pass
        except OSError:
            continue


def prewarm(profile_id=None, relay=None):
    """打开应用或改选出口时提前完成本次「开始连接」将用到的内核校验。

    生成与 select_and_apply 完全相同的配置，使连接时校验缓存命中；不写设置、不发起外部网络探测，自动模式先核对服务能力。"""
    preferences = settings()
    uid = preferences.get('current_subscription_uid')
    profile_id = preferences.get('selected_profile_id', '') if profile_id is None else profile_id
    # 尚未生成控制令牌时，开始连接会新建令牌，预先校验的配置必然不同，直接跳过。
    if not uid or not preferences.get('controller_secret'):
        return {'prewarmed': False}
    try:
        profile = chosen_profile(profile_id)
        source = cached(subscription(uid))
        resolved_relay = resolve_relay_choice(uid, source, preferences, explicit_relay=relay)
        if not resolved_relay:
            return {'prewarmed': False}

        if resolved_relay == AUTO_RELAY:
            # 预热阶段缺能力、未注册或状态未知时静默跳过，留待正式连接给出提示。
            state = service_status()
            if (state.get('state_known') is False
                    or state.get('service_status') == 'notRegistered'
                    or AUTO_RELAY_CAPABILITY not in (state.get('capabilities') or [])):
                return {'prewarmed': False}
            pool = build_auto_pool(uid)
            config = generate_config(source, profile, AUTO_RELAY, preferences, auto_pool=pool)
        else:
            config = generate_config(source, profile, resolved_relay, preferences)

        cache_hit = validate_core(config)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError):
        # 预热只是性能优化；任何问题留给真正的连接流程给出明确错误。
        return {'prewarmed': False}
    # 网络服务启动前也会用自己的内核副本校验并加载地理数据，提前读入页缓存可缩短首次启动。
    warm_file_cache([SERVICE_ROOT / 'mihomo', SERVICE_ROOT / 'geodata' / 'geosite.dat',
                     SERVICE_ROOT / 'geodata' / 'Country.mmdb'])
    return {'prewarmed': True, 'cache_hit': cache_hit}


def choose_subscription(uid):
    require_settled()
    item = subscription(uid)
    preferences = settings(create=True)
    if known_service_status().get('running'):
        return select_and_apply(uid=uid)
    # 离线时仅选择，真正接管网络必须由用户点击启动。
    preferences['current_subscription_uid'] = uid
    preferences['relays'][uid] = resolve_relay_choice(uid, cached(item), preferences)
    put_json(DATA / 'settings.json', preferences)
    return {**status(), 'message': '已选择订阅，独立服务尚未启动。'}


USAGE_MAX_BYTES = (1 << 63) - 1
USAGE_MIN_EXPIRY = 946684800  # 2000-01-01 UTC；0 表示未提供期限，不能推断永久有效。
USAGE_MAX_EXPIRY = 4102444800  # 2100-01-01 UTC
USAGE_FIELDS = {'upload': 'upload_bytes', 'download': 'download_bytes', 'total': 'total_bytes', 'expire': 'expires_at'}


def usage_integer(value, expiry=False):
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,19}', value.strip()):
        value = int(value.strip())
    if type(value) is not int or not 0 <= value <= USAGE_MAX_BYTES:
        return None
    if expiry and not USAGE_MIN_EXPIRY <= value <= USAGE_MAX_EXPIRY:
        return None
    return value


def usage_timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value)
        if parsed.tzinfo is None or not 2000 <= parsed.year <= 2100:
            return None
    except ValueError:
        return None
    return value


def empty_subscription_usage(reason='尚未获取订阅用量信息。', checked_at=None):
    return {**{field: None for field in USAGE_FIELDS.values()}, 'used_bytes': None, 'remaining_bytes': None,
            'status': 'unknown', 'source': None, 'fetched_at': None, 'checked_at': checked_at, 'reason': reason}


def public_subscription_usage(value):
    result = empty_subscription_usage()
    if not isinstance(value, dict):
        return result
    for field in USAGE_FIELDS.values():
        result[field] = usage_integer(value.get(field), expiry=field == 'expires_at')
    upload, download, total = (result[field] for field in ('upload_bytes', 'download_bytes', 'total_bytes'))
    if upload is not None and download is not None and upload + download <= USAGE_MAX_BYTES:
        result['used_bytes'] = upload + download
    if result['used_bytes'] is not None and total is not None:
        result['remaining_bytes'] = max(0, total - result['used_bytes'])
    has_data = any(result[field] is not None for field in USAGE_FIELDS.values())
    result['status'] = value.get('status') if has_data and value.get('status') in ('fresh', 'stale') else 'unknown'
    result['source'] = value.get('source') if value.get('source') in ('subscription-userinfo', 'clash-extra') else None
    for field in ('fetched_at', 'checked_at'):
        result[field] = usage_timestamp(value.get(field))
    # 错误文字来自程序固定集合，不输出订阅 URL、HTTP 正文或未知缓存字符串。
    reasons = {'尚未获取订阅用量信息。', '部分流量或到期字段未提供或格式不正确。',
               '订阅服务未返回用量信息。', '订阅用量信息格式不正确。', '订阅用量刷新失败，已保留上次数据。',
               '来自 Clash 本地缓存，尚未从订阅服务刷新。', '本地订阅文件未提供账号用量信息。', ''}
    if isinstance(value.get('reason'), str) and value['reason'] in reasons:
        result['reason'] = value['reason']
    return result


def parse_subscription_userinfo(header, checked_at=None):
    checked_at = checked_at or now()
    if header is None or header == '':
        return empty_subscription_usage('订阅服务未返回用量信息。', checked_at)
    if not isinstance(header, str) or len(header) > 8192:
        return empty_subscription_usage('订阅用量信息格式不正确。', checked_at)
    fields = {}
    for part in header.split(';'):
        key, separator, value = part.partition('=')
        key = key.strip().lower()
        if key not in USAGE_FIELDS:
            continue
        # 重复字段有歧义；单独将该字段置为未知，不能悄悄采用最后一个值。
        fields[key] = None if not separator or key in fields else value.strip()
    result = empty_subscription_usage(checked_at=checked_at)
    for key, target in USAGE_FIELDS.items():
        result[target] = usage_integer(fields.get(key), expiry=key == 'expire')
    has_data = any(result[field] is not None for field in USAGE_FIELDS.values())
    if not has_data:
        return empty_subscription_usage('订阅用量信息格式不正确。', checked_at)
    result.update(status='fresh', source='subscription-userinfo', fetched_at=checked_at,
                  reason='' if all(result[field] is not None for field in USAGE_FIELDS.values()) else '部分流量或到期字段未提供或格式不正确。')
    return public_subscription_usage(result)


def merge_subscription_usage(previous, incoming):
    incoming = public_subscription_usage(incoming)
    if incoming['status'] == 'fresh':
        # 同一次响应构成一个快照；缺字段不与上次值混合成看似完整的新数据。
        return incoming
    previous = public_subscription_usage(previous)
    if previous['status'] != 'unknown':
        return {**previous, 'status': 'stale', 'checked_at': incoming['checked_at'], 'reason': incoming['reason']}
    return incoming


def clash_subscription_usage(source):
    extra = source.get('extra')
    if not isinstance(extra, dict):
        return empty_subscription_usage()
    values = {target: usage_integer(extra.get(key), expiry=key == 'expire') for key, target in USAGE_FIELDS.items()}
    updated = usage_integer(source.get('updated'), expiry=True)
    fetched_at = datetime.datetime.fromtimestamp(updated, datetime.timezone.utc).isoformat() if updated else None
    return public_subscription_usage({**values, 'status': 'stale', 'source': 'clash-extra',
                                      'fetched_at': fetched_at, 'reason': '来自 Clash 本地缓存，尚未从订阅服务刷新。'})


SUBSCRIPTION_NAME_MAX_LENGTH = 80


def clean_subscription_name(value, strip_extension=True):
    if not isinstance(value, str) or len(value) > 4096:
        return ''
    value = unicodedata.normalize('NFC', value)
    value = ''.join(char for char in value if unicodedata.category(char) not in ('Cc', 'Cf', 'Cs'))
    value = ' '.join(value.split()).strip()
    if strip_extension:
        value = re.sub(r'\.(yaml|yml)$', '', value, flags=re.IGNORECASE).strip()
    return value[:SUBSCRIPTION_NAME_MAX_LENGTH].rstrip()


def profile_title_name(value):
    if not isinstance(value, str) or len(value) > 4096:
        return ''
    value = value.strip()
    if value.lower().startswith('base64:'):
        payload = value[7:].strip()
        try:
            value = base64.b64decode(payload + '=' * (-len(payload) % 4), validate=True).decode('utf-8')
        except (binascii.Error, UnicodeError, ValueError):
            return ''
    return clean_subscription_name(value)


def disposition_filename_name(value):
    if not isinstance(value, str) or len(value) > 4096:
        return ''
    # RFC 6266 / RFC 5987：filename* 优先于 filename，解析引号与 quoted-pair。
    pattern = r';\s*(filename\*?)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))'
    parameters = {}
    for match in re.finditer(pattern, value, flags=re.IGNORECASE):
        key = match.group(1).lower()
        raw = re.sub(r'\\(.)', r'\1', match.group(2)) if match.group(2) is not None else match.group(3).strip()
        parameters[key] = '' if key in parameters else raw
    for key in ('filename*', 'filename'):
        candidate = parameters.get(key, '')
        if not candidate:
            continue
        if key == 'filename*':
            parts = candidate.split("'", 2)
            if len(parts) != 3 or parts[0].lower() not in ('utf-8', 'iso-8859-1', 'us-ascii'):
                continue
            if re.search(r'%(?![0-9A-Fa-f]{2})', parts[2]):
                continue
            try:
                candidate = urllib.parse.unquote_to_bytes(parts[2]).decode(parts[0], errors='strict')
            except (UnicodeError, LookupError):
                continue
        # 仅采用服务商明确给出的文件名；丢弃其目录部分，不读取订阅 URL 路径。
        candidate = candidate.replace('\\', '/').rsplit('/', 1)[-1]
        name = clean_subscription_name(candidate)
        if name:
            return name
    return ''


def subscription_response_name(headers, url):
    title = profile_title_name(headers.get('profile-title') or headers.get('Profile-Title'))
    if title:
        return {'name': title, 'name_source': 'profile-title'}
    filename = disposition_filename_name(headers.get('content-disposition') or headers.get('Content-Disposition'))
    if filename:
        return {'name': filename, 'name_source': 'content-disposition'}
    # URL 的 userinfo、路径、query、fragment 可能含订阅凭据，绝不作为显示名。
    host = clean_subscription_name(urllib.parse.urlsplit(url).hostname or '', strip_extension=False)
    return {'name': host or '新订阅', 'name_source': 'url-host'}


def fetch_subscription(url, usage_out=None, headers_only=False, metadata_out=None):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError('订阅链接必须是 HTTP 或 HTTPS 地址。')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        request = urllib.request.Request(url, headers={'User-Agent': 'clash.meta StaticExitManager/0.3'})
        with opener.open(request, timeout=25) as response:
            if urllib.parse.urlsplit(response.url).scheme not in ('http', 'https'):
                raise ValueError('订阅跳转到了不支持的地址。')
            header = response.headers.get('Subscription-Userinfo')
            if hasattr(response.headers, 'get_all'):
                values = response.headers.get_all('Subscription-Userinfo') or []
                header = ';'.join(values) if values else None
            usage = parse_subscription_userinfo(header)
            metadata = subscription_response_name(response.headers, url)
            content = b'' if headers_only else response.read(MAX_SUBSCRIPTION_BYTES + 1)
        if len(content) > MAX_SUBSCRIPTION_BYTES:
            raise ValueError('订阅文件超过大小限制。')
        decoded = content.decode('utf-8-sig')
        if usage_out is not None:
            usage_out.update(usage)
        if metadata_out is not None:
            metadata_out.update(metadata)
        return decoded
    except urllib.error.HTTPError as error:
        # 服务器已应答但拒绝提供订阅：说明状态码，不回显链接中的令牌。
        code = error.code
        error.close()
        if code in (401, 403):
            reason = '订阅服务器拒绝访问（HTTP %d），通常是订阅已失效、被重置，或服务商限制了当前网络出口的 IP/地区' % code
        elif code == 404:
            reason = '订阅服务器找不到该订阅（HTTP 404），请确认链接完整且未被重置'
        elif code == 429:
            reason = '订阅服务器请求过于频繁（HTTP 429），请稍后再试'
        else:
            reason = '订阅服务器返回错误（HTTP %d）' % code
        raise RuntimeError(reason + '，原缓存保持不变。') from None
    except (OSError, UnicodeError):
        raise RuntimeError('订阅下载失败，原缓存保持不变。') from None


def parse_subscription_text(content):
    with tempfile.TemporaryDirectory(prefix='static-exit-subscription-') as directory:
        source = Path(directory) / 'subscription.yaml'
        write(source, content)
        return normalize_subscription(parse_yaml(source))


def save_subscription(item, config):
    """校验并保存订阅，按本次可选节点更新中转选择。

    :param item: 订阅目录项字典。
    :param config: 规范化的订阅配置字典。
    :return: 无。
    """
    require_settled()
    validate_subscription(config)

    entries = subscriptions()
    is_new = not any(entry['uid'] == item['uid'] for entry in entries)
    if is_new:
        entries.append(item)
    else:
        entries = [item if entry['uid'] == item['uid'] else entry for entry in entries]

    put_json(cache_path(item), config)
    put_json(DATA / 'subscriptions.json', entries)

    preferences = settings(create=True)
    names = available_nodes(config)
    changed = False

    # 首次设置当前订阅与写入该 UID 默认值分开处理：新增订阅不抢占已有当前订阅。
    if not preferences['current_subscription_uid']:
        preferences['current_subscription_uid'] = item['uid']
        changed = True

    if is_new or item['uid'] not in preferences['relays']:
        preferences['relays'][item['uid']] = AUTO_RELAY if names else ''
        changed = True
    else:
        resolved = _saved_relay_choice(item['uid'], names, preferences)
        if preferences['relays'].get(item['uid']) != resolved:
            preferences['relays'][item['uid']] = resolved
            changed = True

    if changed:
        put_json(DATA / 'settings.json', preferences)


def add_subscription(name, url):
    require_settled()
    usage, metadata = {}, {}
    config = parse_subscription_text(fetch_subscription(url, usage_out=usage, metadata_out=metadata))
    display_name = clean_subscription_name(name, strip_extension=False) or metadata.get('name') or subscription_response_name({}, url)['name']
    item = {'uid': str(uuid.uuid4()), 'name': display_name, 'kind': 'remote', 'url': url,
            'updated_at': now(), 'usage': public_subscription_usage(usage)}
    save_subscription(item, config)
    return {**status(), 'message': '订阅已导入并通过内核校验。'}


def import_subscription(path, name=''):
    require_settled()
    path = Path(path)
    if path.stat().st_size > MAX_SUBSCRIPTION_BYTES:
        raise ValueError('订阅文件超过大小限制。')
    config = normalize_subscription(parse_yaml(path))
    item = {'uid': str(uuid.uuid4()), 'name': name.strip() or path.stem, 'kind': 'local', 'updated_at': now(),
            'usage': empty_subscription_usage('本地订阅文件未提供账号用量信息。')}
    save_subscription(item, config)
    return {**status(), 'message': '本地订阅已导入。'}


def update_subscription(uid):
    """更新远程订阅的缓存，运行中的自动配置需重新验证出口。

    :param uid: 要更新的远程订阅 UID。
    :return: 当前目录状态及更新后的连接结果。
    """
    require_settled()
    old = subscription(uid)
    if old.get('kind') != 'remote' or not old.get('url'):
        raise ValueError('本地订阅没有更新链接，请重新导入文件。')
    usage = {}
    config = parse_subscription_text(fetch_subscription(old['url'], usage_out=usage))
    validate_subscription(config)
    item = {**old, 'updated_at': now(), 'cache_id': str(uuid.uuid4()),
            'usage': merge_subscription_usage(old.get('usage'), usage)}
    preferences = settings(create=True)
    live_state = known_service_status(allow_stopped_error=True)
    running = bool(live_state.get('running'))
    active_cfg = read_json(DATA / 'active.json', None) if running else None
    running_auto = running and is_auto_config(active_cfg)

    if running_auto or (preferences['current_subscription_uid'] == uid and running):
        try:
            profile = chosen_profile(preferences['selected_profile_id'])
        except ValueError:
            raise ValueError('当前静态 IP 已从库中删除，请重新选择后更新。') from None

        original_entries = subscriptions()
        new_entries = [item if entry['uid'] == uid else entry for entry in original_entries]
        next_preferences = copy.deepcopy(preferences)
        auto_pool = None

        if running_auto:
            primary_uid = preferences['current_subscription_uid']
            auto_pool = build_auto_pool(primary_uid, entries=new_entries, cache_overrides={uid: config})
            candidate = generate_config(config if uid == primary_uid else {}, profile, AUTO_RELAY, preferences, auto_pool=auto_pool)
            next_preferences['active_auto_subscriptions'] = auto_pool['subscription_names']
        else:
            relay = preferences['relays'].get(uid)
            if relay not in available_nodes(config):
                raise ValueError('新订阅已移除当前中转节点，已保留旧缓存；请先换中转或停止服务后再更新。')
            candidate = generate_config(config, profile, relay, preferences)

        # 新缓存不可变；校验与连接验证通过后才切换 subscriptions.json 指针。
        put_json(cache_path(item), config)
        result = transaction(candidate, next_preferences, profile.get('expected', '') if profile else '',
                             commit=lambda: put_json(DATA / 'subscriptions.json', new_entries),
                             rollback_commit=lambda: put_json(DATA / 'subscriptions.json', original_entries))
        result['message'] = '订阅已更新，' + ('静态出口' if profile else '中转出口') + '保持可用。'
        if auto_pool and auto_pool['warnings']:
            result['message'] += ' ' + ' '.join(auto_pool['warnings'][:2])
        if preferences.get('sync_timezone') and result.get('ip'):
            timezone, warning = follow_exit_timezone(result['ip'], result if running_auto else None)
            result['message'] += warning or ' 系统时区已跟随出口设为 ' + timezone + '。'
        if result.get('ip'):
            reconcile_auto_browser_language_on_verified_ip(result['ip'])
        return connection_reply(result)

    save_subscription(item, config)
    return {**status(), 'message': '订阅已更新并通过内核校验。'}


def public_subscriptions(entries, current_uid):
    return [{'uid': item['uid'], 'name': item['name'], 'current': item['uid'] == current_uid,
             'kind': item.get('kind', 'local'), 'updated_at': item.get('updated_at', ''),
             'usage': public_subscription_usage(item.get('usage'))} for item in entries]


def refresh_subscription_usage(uid):
    require_settled()
    old = subscription(uid)
    previous = old.get('usage')
    # 升级前迁移过的订阅没有 usage，可按原 UID 读取本机缓存；不按同名猜账号。
    if previous is None and old.get('migrated_uid') and (VERGE / 'profiles.yaml').exists():
        try:
            meta = parse_yaml(VERGE / 'profiles.yaml')
            source = next((entry for entry in meta.get('items', []) if entry.get('uid') == old['migrated_uid']), {})
            previous = clash_subscription_usage(source)
        except (OSError, RuntimeError, ValueError):
            pass
    usage = {}
    if old.get('kind') != 'remote' or not old.get('url'):
        usage = empty_subscription_usage('本地订阅文件未提供账号用量信息。', now())
    else:
        try:
            fetch_subscription(old['url'], usage_out=usage, headers_only=True)
        except (OSError, RuntimeError, ValueError):
            usage = empty_subscription_usage('订阅用量刷新失败，已保留上次数据。', now())
    usage = merge_subscription_usage(previous, usage)
    entries = subscriptions()
    entries = [{**item, 'usage': usage} if item['uid'] == uid else item for item in entries]
    put_json(DATA / 'subscriptions.json', entries)
    current_uid = settings()['current_subscription_uid']
    selected = next((item for item in entries if item['uid'] == current_uid), {})
    message = ('订阅用量已刷新。' if usage['status'] == 'fresh' else '') + usage['reason']
    return {'subscriptions': public_subscriptions(entries, current_uid), 'subscription_uid': current_uid,
            'subscription_usage': public_subscription_usage(selected.get('usage')), 'message': message}


def prune_backups():
    """滚动裁剪历史配置备份目录，保留最近 BACKUP_KEEP_LIMIT 份及 last-backup 引用。

    :return: 无。
    """
    backup_root = DATA / 'backups'
    if not backup_root.is_dir():
        return

    try:
        candidates = [entry for entry in backup_root.iterdir() if entry.is_dir() and not entry.is_symlink()]
        if len(candidates) <= BACKUP_KEEP_LIMIT:
            return

        pointer = DATA / 'last-backup'
        raw = pointer.read_text().strip() if pointer.exists() else ''
        protected = Path(raw).resolve() if raw else None

        # 按修改时间与目录名倒序保留最新备份；旧目录清理失败不影响已提交的网络事务。
        ordered = sorted(candidates, key=lambda item: (item.stat().st_mtime, item.name), reverse=True)
        for entry in ordered[BACKUP_KEEP_LIMIT:]:
            if entry.resolve() == protected:
                continue
            shutil.rmtree(entry, ignore_errors=True)
    except OSError:
        pass


def delete_subscription(uid):
    """删除指定订阅及其关联中转选项和测速缓存，保留订阅文件缓存供历史备份恢复。

    :param uid: 待删除订阅的唯一标识。
    :return: 更新后的状态字典及提示信息。
    """
    require_settled()
    item = subscription(uid)
    preferences = settings(create=True)
    if preferences['current_subscription_uid'] == uid and known_service_status().get('running'):
        raise ValueError('请先停止独立服务或切换到其他订阅，再删除当前订阅。')

    entries = [entry for entry in subscriptions() if entry['uid'] != uid]
    put_json(DATA / 'subscriptions.json', entries)
    # 不删除版本缓存：历史备份仍可能引用它，恢复不能因此失效。
    preferences['relays'].pop(uid, None)
    if preferences['current_subscription_uid'] == uid:
        preferences['current_subscription_uid'] = entries[0]['uid'] if entries else ''
    put_json(DATA / 'settings.json', preferences)

    prune_node_delay_cache({entry['uid'] for entry in entries})
    return {**status(), 'message': '订阅已从独立管理器删除。'}


def import_runtime_proxy(config):
    proxy = next((item for item in config.get('proxies', []) if item.get('name') == EXIT_NAME), None)
    if proxy is None or proxy.get('type') not in ('socks5', 'http'):
        return False
    summary = summary_proxy(config)
    try:
        ipaddress.ip_address(summary['server'])
        expected = summary['server']
    except ValueError:
        expected = ''
    old = next((item for item in profiles() if (item['server'], item['port'], item['username']) ==
                (proxy['server'], proxy['port'], proxy.get('username', ''))), None)
    value = {**summary, 'name': old['name'] if old else summary['server'],
             'username': proxy.get('username', ''), 'password': proxy.get('password', ''),
             'expected': old.get('expected', expected) if old else expected,
             'expired': old.get('expired', '') if old else '', 'replace_password': True}
    if old:
        value['id'] = old['id']
    result = save(value)
    return next(item['id'] for item in result['profiles'] if item['server'] == proxy['server'] and
                item['port'] == proxy['port'] and item['username'] == proxy.get('username', ''))


def migrate():
    require_settled()
    state = known_service_status()
    if state.get('running'):
        raise ValueError('请先停止独立服务再迁移，避免改变正在使用的订阅记录。')
    meta = parse_yaml(VERGE / 'profiles.yaml')
    original_entries = subscriptions()
    entries = copy.deepcopy(original_entries)
    original_preferences = settings(create=True)
    preferences = copy.deepcopy(original_preferences)
    staged = []
    skipped = 0
    runtime_path = VERGE / 'clash-verge.yaml'
    legacy_runtime = parse_yaml(runtime_path) if runtime_path.exists() else {}
    runtime_group = next((group for group in legacy_runtime.get('proxy-groups', []) if group.get('name') == RELAY_NAME), {})
    runtime_choices = runtime_group.get('proxies', [])
    runtime_relay = runtime_choices[0] if len(runtime_choices) == 1 else None
    legacy_relays = read_json(LIBRARY / 'subscription-relays.json', {})
    # 全部读取和内核校验通过后，才提交独立版订阅目录；任一订阅失败不会形成半迁移。
    for source in meta.get('items', []):
        if source.get('type') not in ('remote', 'local') or not source.get('file'):
            continue
        item = next((entry for entry in entries if entry.get('migrated_uid') == source.get('uid')), None)
        existed = item is not None
        if item:
            skipped += 1
            config = cached(item)
            if not item.get('usage'):
                item['usage'] = clash_subscription_usage(source)
        else:
            filename = Path(source['file'])
            if filename.is_absolute() or '..' in filename.parts:
                raise ValueError('Clash 订阅文件路径异常，未迁移该订阅。')
            config = normalize_subscription(parse_yaml(VERGE / 'profiles' / filename))
            validate_subscription(config)
            item = {'uid': str(uuid.uuid4()), 'name': source.get('name') or '导入订阅',
                    'kind': source['type'], 'migrated_uid': source.get('uid'), 'updated_at': now(),
                    'usage': clash_subscription_usage(source)}
            if source['type'] == 'remote':
                item['url'] = source.get('url', '')
            staged.append((item, config))
            entries.append(item)
        choices = ([runtime_relay] if source.get('uid') == meta.get('current') else [])
        choices += [legacy_relays.get(source.get('uid'))]
        choices += [entry.get('now') for entry in source.get('selected', [])]
        names = available_nodes(config)
        existing_choice = preferences['relays'].get(item['uid'], '')
        # 重复迁移保留独立版已有的有效选择；新迁移条目优先有效旧手动选择，否则默认自动选择。
        if existed and ((existing_choice == AUTO_RELAY and names) or (existing_choice in names)):
            preferences['relays'][item['uid']] = existing_choice
        else:
            matched_legacy = next((choice for choice in choices if choice in names), None)
            preferences['relays'][item['uid']] = matched_legacy if matched_legacy is not None else (AUTO_RELAY if names else '')
        if source.get('uid') == meta.get('current'):
            preferences['current_subscription_uid'] = item['uid']
    if not preferences['current_subscription_uid'] and entries:
        preferences['current_subscription_uid'] = entries[0]['uid']
    # 钥匙串授权可能被拒绝；它发生在订阅目录提交之前，用户可以直接重试迁移。
    imported_profile = import_runtime_proxy(legacy_runtime) if legacy_runtime else False
    if imported_profile:
        preferences['selected_profile_id'] = imported_profile
    elif not preferences['selected_profile_id'] and profiles():
        preferences['selected_profile_id'] = profiles()[0]['id']
    preferences['migrated_at'] = now()
    try:
        for item, config in staged:
            put_json(cache_path(item), config)
        put_json(DATA / 'subscriptions.json', entries)
        put_json(DATA / 'settings.json', preferences)
    except Exception:
        put_json(DATA / 'subscriptions.json', original_entries)
        put_json(DATA / 'settings.json', original_preferences)
        raise RuntimeError('迁移保存失败，原订阅目录已保留；可以重试。') from None
    return {**status(), 'message': f'已迁移 {len(staged)} 个订阅，跳过 {skipped} 个已迁移订阅。Clash 配置未改动，独立服务未启动。'}


def summary_proxy(config):
    proxy = next((entry for entry in (config or {}).get('proxies', []) if entry.get('name') == EXIT_NAME), None)
    if proxy is None:
        return None
    return {'server': proxy.get('server', ''), 'port': proxy.get('port', 0),
            'protocol': 'https' if proxy.get('type') == 'http' and proxy.get('tls') else proxy.get('type', '')}


def auto_summary_fields(state, entries, active_auto_subs, running_auto=True):
    """将服务自动选点状态格式化为前端展示字段，供 status 与 verify 共用。

    :param state: 服务返回的自动选点状态字典。
    :param entries: 当前订阅列表，用于优先解析实时显示名。
    :param active_auto_subs: 本代自动池 UID 到订阅名的快照字典。
    :param running_auto: 当前是否处于运行中的自动模式。
    :return: 包含 auto_relay_state、活动节点、来源与延迟的字典。
    """
    auto_relay_state = str(state.get('auto_relay_state') or 'unknown') if running_auto else 'inactive'
    exposed_active = running_auto and auto_relay_state in ('ready', 'degraded')

    active_uid = str(state.get('active_subscription_uid') or '') if exposed_active else ''
    live_sub = next((item for item in entries if item['uid'] == active_uid), None) if active_uid else None
    cached_name = active_auto_subs.get(active_uid, '') if isinstance(active_auto_subs, dict) else ''
    active_subscription = (live_sub['name'] if live_sub else (cached_name if isinstance(cached_name, str) else '')) if active_uid else ''
    raw_delay = state.get('active_relay_delay_ms') if exposed_active else None
    active_delay = raw_delay if type(raw_delay) is int and 1 <= raw_delay <= NODE_DELAY_MAX_MS else None

    return {
        'auto_relay_state': auto_relay_state,
        'active_relay': str(state.get('active_relay') or '') if exposed_active else '',
        'active_subscription_uid': active_uid,
        'active_subscription': active_subscription,
        'active_fallback': bool(state.get('active_fallback')) if exposed_active else False,
        'active_relay_delay_ms': active_delay,
    }


def status(state=None):
    """返回当前目录、配置与服务状态。

    :param state: 可选的已获取服务状态字典，传入时复用以避免重复发起 XPC 查询。
    :return: 脱敏状态字典，自动模式带有配置、网络及选点版本。
    """
    preferences = settings()
    entries = subscriptions()
    selected = next((item for item in entries if item['uid'] == preferences['current_subscription_uid']), None)
    proxies = list(_selectable_proxies(cached(selected))) if selected else []
    state = service_status() if state is None else state
    running = bool(state.get('running'))
    active = read_json(DATA / 'active.json', None) if running else None

    # 选中项与返回列表共用本次读取，已连接时仍以活动配置中的出口为准。
    profile_list = profiles()
    selected_profile = next((profile for profile in profile_list if profile['id'] == preferences['selected_profile_id']), None)
    configured = summary_proxy(active) if running else ({key: selected_profile[key] for key in ('server', 'port', 'protocol')} if selected_profile else None)

    # 中转选择、界面顺序和延迟摘要使用同一批可选节点，不跨请求缓存订阅。
    names = [node['name'] for node in proxies]
    relay = _saved_relay_choice(selected['uid'], names, preferences) if selected else ''
    running_auto = running and (bool(state.get('auto_relay')) if 'auto_relay' in state else is_auto_config(active))
    auto_relay = running_auto if running else (relay == AUTO_RELAY)

    raw_auto_subs = preferences.get('active_auto_subscriptions') if running_auto else {}
    active_auto_subs = (
        {str(k): str(v) for k, v in raw_auto_subs.items() if isinstance(k, str) and isinstance(v, str)}
        if isinstance(raw_auto_subs, dict) else {}
    )
    summary = auto_summary_fields(state, entries, active_auto_subs, running_auto=running_auto)
    route_exclude = read_route_exclude_state()
    route_exclude_pending = False
    # 外部编辑只改变磁盘文件，需把它与当前 active.json 的有效集合分开展示。
    if running and not route_exclude['error']:
        route_exclude_pending = has_pending_route_exclude(
            active, route_exclude['effective_cidrs'], route_exclude['gateways'],
            gateway_private_cidrs=route_exclude['gateway_private_cidrs'],
            running_private_cidrs=state.get('vpn_gateway_private_cidrs'),
        )

    return {'subscription': selected['name'] if selected else '未选择订阅',
            'subscription_uid': selected['uid'] if selected else '',
            'subscriptions': public_subscriptions(entries, preferences['current_subscription_uid']),
            'subscription_usage': public_subscription_usage(selected.get('usage') if selected else None),
            'nodes': names, 'node_delays': _cached_delays_for_proxies(selected['uid'], proxies) if selected else {},
            'relay': relay,
            'auto_relay': auto_relay,
            **summary,
            'active_auto_subscriptions': active_auto_subs,
            'auto_generation': str(state.get('auto_generation') or '') if running_auto else '',
            'config_generation': str(state.get('config_generation') or '') if running else '',
            'network_generation': int(state.get('network_generation') or 0) if running else 0,
            'selection_version': int(state.get('selection_version') or 0) if running_auto else 0,
            'link_state': str(state.get('link_state') or '') if running else 'inactive',
            'tun_healthy': bool(state.get('tun_healthy')) if 'tun_healthy' in state else bool(state.get('tun')),
            'capabilities': state.get('capabilities') if isinstance(state.get('capabilities'), list) else [],
            'profiles': profile_list, 'selected_profile_id': preferences['selected_profile_id'], 'selected_id': preferences['selected_profile_id'],
            'migrated': bool(preferences.get('migrated_at')), 'global_static': bool(preferences.get('global_static')), 'direct_whitelist': preferences.get('direct_whitelist') or [],
            'relay_only_targets': preferences.get('relay_only_targets', []),
            'route_exclude_builtin': route_exclude['builtin'],
            'route_exclude_custom': route_exclude['custom_cidrs'],
            'route_exclude_gateways': route_exclude['gateways'],
            'vpn_gateway_addresses': state.get('vpn_gateway_addresses', {}) if running else {},
            'vpn_gateway_retained': state.get('vpn_gateway_retained', {}) if running else {},
            'vpn_gateway_private_cidrs': state.get('vpn_gateway_private_cidrs', []) if running else [],
            'vpn_gateway_verified': bool(running and state.get('vpn_gateway_verified')),
            'vpn_gateway_pending': bool(running and state.get('vpn_gateway_pending')),
            'vpn_gateway_warning': state.get('vpn_gateway_warning', '') if running else '',
            'route_exclude_limit': route_exclude['limit'],
            'route_exclude_path': route_exclude['path'],
            'route_exclude_error': route_exclude['error'],
            'route_exclude_pending': route_exclude_pending,
            'sync_timezone': bool(preferences.get('sync_timezone')),
            **browser_language_summary(preferences, running=running),
            'timezone': state.get('timezone', '') if running else '', 'service_status': state.get('service_status', 'unavailable'),
            'running': running, 'tun': bool(state.get('tun')),
            'mode': 'rule' if running else 'stopped', 'mixed_port': state.get('mixed_port', MIXED_PORT),
            'configured_exit': configured, 'backup': (DATA / 'last-backup').exists(),
            'recovery_needed': (DATA / 'pending.json').exists(), 'state_known': state.get('state_known', True), 'service_error': state.get('service_error', '')}


def raise_if_link_unavailable(state, supports_recovery, *, trigger_waiting_recheck=False, check_tun_field=False):
    """按服务链路与 TUN 健康态抛出对应恢复提示，供手动重检各阶段共用。

    :param state: 服务返回的状态或只读摘要字典。
    :param supports_recovery: 服务是否声明网络恢复能力。
    :param trigger_waiting_recheck: 处于 `waiting` 态时是否同时通知服务触发重探。
    :param check_tun_field: 为真时检查完整状态的 `tun` 字段，否则在具备恢复能力时检查 `tun_healthy`。
    """
    link_state = str(state.get('link_state') or '') if supports_recovery else ''
    if link_state == 'offline':
        raise RuntimeError('当前无可用物理网络，连上网络后将自动恢复连接。')

    if link_state == 'recovering':
        raise RuntimeError('网络切换中，正在自动恢复连接，请稍候。')

    if link_state == 'waiting':
        if trigger_waiting_recheck:
            notify_recheck_auto_relay()
            raise RuntimeError('当前网络暂不可通，已触发重探，网络通畅后将自动恢复。')

        raise RuntimeError('当前网络暂不可通，网络通畅后将自动恢复。')

    tun_missing = (not state.get('tun')) if check_tun_field else (supports_recovery and not state.get('tun_healthy'))
    if link_state == 'tun_conflict' or tun_missing:
        raise RuntimeError('内核运行中，但整机 TUN 路由未生效；请停止后检查其他 VPN。')


def await_manual_reselect(seed, deadline, supports_recovery):
    """轮询服务内存摘要，等待指定序号的手动最低延迟寻优收敛。

    :param seed: `reselect_auto_relay` 返回的初始摘要（含目标序号与代次）。
    :param deadline: 单调时钟截止时间。
    :param supports_recovery: 服务是否声明网络恢复能力。
    :return: 寻优收敛后的最新服务摘要；超时且原线路仍健康时按 `fallback_kept` 返回。
    """
    target_seq = seed.get('manual_reselect_seq')
    expected_auto_gen = str(seed.get('auto_generation') or '')
    expected_net_gen = seed.get('network_generation')
    started = time.monotonic()
    snap = seed

    while True:
        if snap is None:
            snap = auto_relay_status()

        if not snap.get('running'):
            raise RuntimeError('独立内核已退出，请重新连接。')

        raise_if_link_unavailable(snap, supports_recovery)

        current_auto_gen = str(snap.get('auto_generation') or '')
        if expected_auto_gen and current_auto_gen != expected_auto_gen:
            raise RuntimeError('检测期间中转线路已变化，请重新检测出口。')

        if expected_net_gen is not None and snap.get('network_generation') != expected_net_gen:
            raise RuntimeError('检测期间中转线路已变化，请重新检测出口。')

        current_seq = snap.get('manual_reselect_seq')
        status_text = str(snap.get('manual_reselect_status') or '')
        if current_seq != target_seq or status_text == 'cancelled':
            raise RuntimeError('检测期间中转线路已变化，请重新检测出口。')

        if status_text != 'running':
            return snap

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            # 后端兜底超时时若原节点仍健康，按异常保留原线路收口，不中断当前连接。
            if snap.get('auto_relay_state') in ('ready', 'degraded'):
                return {**snap, 'manual_reselect_status': 'fallback_kept', 'manual_reselect_incomplete': False}

            raise RuntimeError('中转探测未完成，请稍后重试。')

        interval = 0.25 if (time.monotonic() - started) < 3.0 else 0.5
        time.sleep(min(interval, remaining))
        snap = None


def format_verify_message(reselect_status, source_state, relay_only, warning, timezone_notice, compat_notice):
    """按本次手动寻优与出口验证结果拼装简洁的用户提示。

    :param reselect_status: 手动寻优收口状态（非寻优模式为空串）。
    :param source_state: 最新服务状态快照。
    :param relay_only: 当前是否为仅中转模式。
    :param warning: 系统路径/网页连通性附加告警。
    :param timezone_notice: 时区跟随结果提示。
    :param compat_notice: 旧版特权服务兼容提示。
    :return: 展示给用户的完整结果提示字符串。
    """
    exit_label = '中转出口' if relay_only else '静态出口'
    base = exit_label + '与系统 TUN 路径验证完成。'
    delay_ms = source_state.get('active_relay_delay_ms')
    delay_text = f'{delay_ms} ms' if type(delay_ms) is int else '延迟未知'
    relay_name = str(source_state.get('active_relay') or '')
    incomplete = bool(source_state.get('manual_reselect_incomplete'))
    tail = warning + timezone_notice + compat_notice

    if reselect_status == 'switched':
        node_detail = f'{relay_name}，{delay_text}' if relay_name else delay_text
        if incomplete:
            return f'部分节点未完成测速，已切换至已测最低延迟中转节点（{node_detail}），{base}' + tail

        return f'已切换至延迟最低中转节点（{node_detail}），{base}' + tail

    if reselect_status == 'kept':
        if incomplete:
            return f'部分节点未完成测速，已保留当前已测最低延迟中转节点（{delay_text}），{base}' + tail

        return f'当前中转节点已为最低延迟（{delay_text}），{base}' + tail

    if reselect_status == 'fallback_kept':
        return f'部分节点测速异常，已保留当前中转节点；{base}' + tail

    return base + tail


def prepare_verify_auto_relay(live_state, reselect_fastest, supports_recovery):
    """核验自动模式中转前置状态；手动重检且服务支持时先完成最低延迟寻优并刷新基线快照。

    :param live_state: `service_status()` 返回的当前服务状态。
    :param reselect_fastest: 是否由用户手动点击「重新检测」触发最低延迟寻优。
    :param supports_recovery: 服务是否声明网络恢复能力。
    :return: `(baseline_state, reselect_status, compat_notice)` 三元组。
    """
    if reselect_fastest and service_supports_manual_fastest_reselect(live_state):
        raw_prev_seq = live_state.get('manual_reselect_seq')
        previous_seq = raw_prev_seq if type(raw_prev_seq) is int else 0
        reselect_snap = service('reselect_auto_relay')
        seq = reselect_snap.get('manual_reselect_seq')
        status_text = str(reselect_snap.get('manual_reselect_status') or '')

        # 未开启新序号且非复用运行中任务，说明服务前置门控拒绝受理，禁止把上一轮结果当成本轮。
        accepted = (
            type(seq) is int
            and seq > 0
            and status_text != 'idle'
            and (seq > previous_seq or status_text == 'running')
        )
        if not accepted:
            raise_if_link_unavailable(reselect_snap, supports_recovery)
            raise RuntimeError('中转状态已变化，请稍后重新检测出口。')

        after_select = await_manual_reselect(
            reselect_snap,
            time.monotonic() + AUTO_PROBE_TIMEOUT_SECONDS,
            supports_recovery,
        )
        reselect_status = str(after_select.get('manual_reselect_status') or '')
        if reselect_status == 'unavailable':
            raise RuntimeError('当前主机场与备用机场均无可用中转节点，已进入阻断并等待自动恢复。')

        if after_select.get('auto_relay_state') not in ('ready', 'degraded'):
            raise RuntimeError('中转状态待确认，请稍后再检测出口。')

        return after_select, reselect_status, ''

    compat_notice = (
        ' 当前网络服务版本较旧，更新网络服务后可支持重新检测切换最低延迟节点。'
        if reselect_fastest
        else ''
    )
    relay_state = str(live_state.get('auto_relay_state') or '')
    if relay_state == 'probing':
        raise RuntimeError('正在按需探测中转节点，请稍后再检测出口。')

    if relay_state == 'unavailable':
        notify_recheck_auto_relay()
        raise RuntimeError('当前暂无可用中转节点，已触发立即重探，请稍后再检测出口。')

    if relay_state not in ('ready', 'degraded'):
        notify_recheck_auto_relay()
        raise RuntimeError('中转状态待确认，请稍后再检测出口。')

    return live_state, '', compat_notice


def verify(reselect_fastest=False):
    """重新实测出口与 TUN 路径；手动触发且处于自动模式时先按主机场优先寻优切换至最低延迟节点。

    :param reselect_fastest: 是否由用户手动点击「重新检测」触发最低延迟节点寻优。
    :return: 同一线路的实测 IP、时间、代次/自动选点版本及可选时区更新。
    """
    live_state = service_status()
    if not live_state.get('running'):
        raise RuntimeError('独立服务尚未启动，请先启动后检测出口。')

    # 恢复期间 tun 可能短暂为假，先按 link_state 给出恢复提示而非误报其他 VPN 冲突。
    supports_recovery = service_supports_network_recovery(live_state)
    raise_if_link_unavailable(live_state, supports_recovery, trigger_waiting_recheck=True, check_tun_field=True)

    active_cfg = read_json(DATA / 'active.json', None)
    auto_mode = bool(live_state.get('auto_relay')) or is_auto_config(active_cfg)
    relay_only = is_relay_only_config(active_cfg)
    reselect_status = ''
    compat_notice = ''

    if auto_mode:
        live_state, reselect_status, compat_notice = prepare_verify_auto_relay(
            live_state, reselect_fastest, supports_recovery
        )

    preferences = settings(create=True)
    profile = next((entry for entry in profiles() if entry['id'] == preferences['selected_profile_id']), {})
    expected = '' if relay_only else profile.get('expected', '')

    try:
        address, system_check = verify_connection(expected)
    except RuntimeError:
        # 寻优已因异常保留原节点时跳过二次复测，避免对刚异常的控制口再次触发探测。
        if auto_mode and reselect_status != 'fallback_kept':
            notify_recheck_auto_relay()
        raise

    verified = {}
    summary = {}
    after_snap = {}
    if auto_mode:
        try:
            after_snap = auto_relay_status()
        except (RuntimeError, OSError, ValueError):
            after_snap = {}

        # 即使仍选中同一节点，切换物理网络或切入冲突态前后的验证结果也不能混用。
        if ((supports_recovery and not service_link_ready(after_snap, auto_mode=True))
                or not auto_exit_matches(after_snap, live_state, relay_only)):
            raise RuntimeError('检测期间中转线路已变化，请重新检测出口。')

        verified = {key: after_snap[key] for key in AUTO_VERSION_KEYS}
        preferences.update({'verified_' + key: value for key, value in verified.items()})

        # 一并返回实测对应的最新活动线路摘要，避免前端受 5 秒心跳延迟误判版本或残留旧状态。
        summary = auto_summary_fields(after_snap, subscriptions(), preferences.get('active_auto_subscriptions'), running_auto=True)
    elif supports_recovery:
        try:
            after_snap = auto_relay_status()
        except (RuntimeError, OSError, ValueError):
            raise RuntimeError('检测期间网络或配置已变化，请重新检测出口。') from None

        # 手动模式下也核对链路就绪以及配置与物理网络代次完整且未变化。
        if (not service_link_ready(after_snap, auto_mode=False)
                or not bool(after_snap.get('config_generation'))
                or type(after_snap.get('network_generation')) is not int
                or after_snap.get('config_generation') != live_state.get('config_generation')
                or after_snap.get('network_generation') != live_state.get('network_generation')):
            raise RuntimeError('检测期间网络或配置已变化，请重新检测出口。')

    generation_fields = {}
    source_state = after_snap or live_state
    if 'config_generation' in source_state:
        config_generation = str(source_state.get('config_generation') or '')
        preferences['verified_config_generation'] = config_generation
        generation_fields['config_generation'] = config_generation

    if 'network_generation' in source_state:
        network_generation = int(source_state.get('network_generation') or 0)
        preferences['verified_network_generation'] = network_generation
        generation_fields['network_generation'] = network_generation

    if 'link_state' in source_state:
        generation_fields['link_state'] = str(source_state.get('link_state') or '')

    if 'tun_healthy' in source_state:
        generation_fields['tun_healthy'] = bool(source_state.get('tun_healthy'))

    # 手动重检通过后一并刷新 tun 与 service_error，避免前端残留旧的路由冲突或等待态。
    generation_fields['tun'] = bool(source_state.get('tun_healthy')) if 'tun_healthy' in source_state else bool(live_state.get('tun'))
    generation_fields['service_error'] = ''

    previous_verified_ip = preferences.get('last_verified_ip', '')
    pending_timezone_ip = preferences.get('timezone_sync_pending_ip', '')
    preferences['last_verified_ip'] = address
    preferences['verified_at'] = now()
    put_json(DATA / 'settings.json', preferences)

    # 出口 IP 变更或上次同 IP 时区同步失败待重试时同步系统时区，失败记录待重试标记以免后续漏同步。
    timezone_fields = {}
    timezone_notice = ''
    needs_timezone_sync = (
        preferences.get('sync_timezone')
        and (address != previous_verified_ip or pending_timezone_ip == address)
    )
    if needs_timezone_sync:
        timezone, tz_warning = follow_exit_timezone(address, verified if auto_mode else None)
        if timezone:
            timezone_fields['timezone'] = timezone
            timezone_notice = ' 系统时区已跟随出口设为 ' + timezone + '。'
            if 'timezone_sync_pending_ip' in preferences:
                preferences.pop('timezone_sync_pending_ip', None)
                put_json(DATA / 'settings.json', preferences)
        elif tz_warning:
            timezone_notice = ' ' + tz_warning
            if preferences.get('timezone_sync_pending_ip') != address:
                preferences['timezone_sync_pending_ip'] = address
                put_json(DATA / 'settings.json', preferences)

    message = format_verify_message(
        reselect_status,
        source_state,
        relay_only,
        system_check.get('warning', ''),
        timezone_notice,
        compat_notice,
    )
    reconcile_auto_browser_language_on_verified_ip(address)
    return {**verified, **generation_fields, **summary, **timezone_fields,
            **browser_language_summary(settings(), running=True),
            'ip': address, 'verified_at': preferences['verified_at'], 'message': message}


def _sync_silent_timezone(actual, snapshot, verified=None):
    """静默核验释放锁后同步出口时区，写入前复核取消标记、开关状态与代次。

    :param actual: 已核验的出口 IP。
    :param snapshot: 核验通过时的服务快照，用于手动模式比对配置与网络代次。
    :param verified: 自动模式传给服务核对的版本字段；手动模式为 None。
    """
    try:
        timezone = exit_timezone(actual)
        if CANCEL_PROBES.is_set() or not settings().get('sync_timezone'):
            return

        if verified is not None:
            service('set_timezone', timezone=timezone, verified=verified)
            return

        # 手动模式下 Helper 的 set_timezone 不核对代次，需在写回前重新确认状态与开关未变化。
        latest_state = auto_relay_status()
        same_generation = (
            bool(latest_state.get('running'))
            and latest_state.get('config_generation') == snapshot.get('config_generation')
            and latest_state.get('network_generation') == snapshot.get('network_generation')
        )
        if not same_generation or CANCEL_PROBES.is_set() or not settings().get('sync_timezone'):
            return

        service('set_timezone', timezone=timezone)
    except (RuntimeError, ValueError, OSError):
        # 时区同步失败不影响已落盘的出口核验结果。
        pass


def silent_verify():
    """后台轻量静默核验出口 IP，并在非阻塞短锁下写回最新核验记录。

    仅在链路已就绪时发起检测，避免在离线或恢复阶段堆积 curl 进程；
    结果提交前复核代次与取消标记，不覆盖并发的用户操作。

    :return: 包含 status、deferred_checks_pending 及成功时出口与代次信息的字典。
    """
    def _reply(payload):
        """为静默核验返回字典统一附加 deferred_checks_pending 标记。"""
        return {**payload, 'deferred_checks_pending': False}

    try:
        snap = auto_relay_status()
    except (RuntimeError, OSError, ValueError):
        return _reply({'status': 'not_ready', 'link_state': ''})

    active_cfg = read_json(DATA / 'active.json', None)
    auto_mode = bool(snap.get('auto_relay')) or is_auto_config(active_cfg)
    relay_only = is_relay_only_config(active_cfg)
    supports_recovery = service_supports_network_recovery(snap)

    def is_ready(state, supports):
        """按服务能力判定当前链路是否允许静默核验。"""
        if supports:
            return service_link_ready(state, auto_mode)

        return bool(state.get('running')) and (not auto_mode or state.get('auto_relay_state') in ('ready', 'degraded'))

    if not is_ready(snap, supports_recovery):
        return _reply({'status': 'not_ready', 'link_state': str(snap.get('link_state') or '')})

    preferences = settings()
    profile = next((entry for entry in profiles() if entry['id'] == preferences['selected_profile_id']), {})
    expected = '' if relay_only else profile.get('expected', '')

    try:
        actual, _system_check = verify_connection(
            expected,
            deferred=True,
            deadline=time.monotonic() + SILENT_VERIFY_TIMEOUT_SECONDS,
        )
    except ProbeCancelled:
        return _reply({'status': 'cancelled'})
    except (RuntimeError, ValueError) as error:
        if CANCEL_PROBES.is_set():
            return _reply({'status': 'cancelled'})

        if auto_mode and isinstance(error, RuntimeError):
            notify_recheck_auto_relay()

        return _reply({'status': 'failed', 'reason': str(error)})

    try:
        after = auto_relay_status()
    except (RuntimeError, OSError, ValueError):
        return _reply({'status': 'stale'})

    if CANCEL_PROBES.is_set():
        return _reply({'status': 'cancelled'})

    after_supports_recovery = service_supports_network_recovery(after)
    # 具备网络恢复能力的服务必须返回有效代次，避免 None == None 或空串误判通过。
    has_valid_after_generation = (
        not after_supports_recovery
        or (bool(after.get('config_generation')) and type(after.get('network_generation')) is int)
    )
    same_generation = (
        after_supports_recovery == supports_recovery
        and is_ready(after, after_supports_recovery)
        and has_valid_after_generation
        and after.get('config_generation') == snap.get('config_generation')
        and after.get('network_generation') == snap.get('network_generation')
        and (not auto_mode or after.get('auto_generation') == snap.get('auto_generation'))
        and (not (auto_mode and relay_only) or after.get('selection_version') == snap.get('selection_version'))
    )
    if not same_generation:
        return _reply({'status': 'stale'})

    verified_at = now()
    config_generation = str(after.get('config_generation') or '')
    network_generation = int(after.get('network_generation') or 0)
    auto_generation = str(after.get('auto_generation') or '') if auto_mode else ''
    selection_version = int(after.get('selection_version') or 0) if auto_mode else 0
    verified = {key: after.get(key) for key in AUTO_VERSION_KEYS} if auto_mode else None

    LIBRARY.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (LIBRARY / 'operation.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return _reply({'status': 'cancelled'})

        if CANCEL_PROBES.is_set():
            return _reply({'status': 'cancelled'})

        # 拿锁后重读最新设置，避免覆盖检测期间发生的用户偏好修改。
        latest_preferences = settings()
        previous_verified_ip = latest_preferences.get('last_verified_ip', '')
        sync_timezone = bool(latest_preferences.get('sync_timezone'))
        latest_preferences['last_verified_ip'] = actual
        latest_preferences['verified_at'] = verified_at
        if actual != previous_verified_ip:
            latest_preferences.pop('timezone_sync_pending_ip', None)
        latest_preferences['verified_config_generation'] = config_generation
        latest_preferences['verified_network_generation'] = network_generation
        if auto_mode:
            latest_preferences['verified_auto_generation'] = auto_generation
            latest_preferences['verified_selection_version'] = selection_version

        put_json(DATA / 'settings.json', latest_preferences)
        _reconcile_auto_language_in_preferences(latest_preferences, actual)
        language_summary = browser_language_summary(latest_preferences, running=True)
        active_auto_subs = latest_preferences.get('active_auto_subscriptions') if auto_mode else {}

    # 释放 operation.lock 后再执行时区查询与 XPC 设置，避免网络请求阻塞用户操作。
    if sync_timezone and actual != previous_verified_ip and not CANCEL_PROBES.is_set():
        _sync_silent_timezone(actual, after, verified if auto_mode else None)

    summary = auto_summary_fields(after, subscriptions(), active_auto_subs, running_auto=True) if auto_mode else {}
    return _reply({
        'status': 'ok',
        'ip': actual,
        'verified_at': verified_at,
        'config_generation': config_generation,
        'network_generation': network_generation,
        'selection_version': selection_version,
        'auto_generation': auto_generation,
        'link_state': str(after.get('link_state') or ''),
        'tun_healthy': bool(after.get('tun_healthy')),
        **summary,
        **language_summary,
    })


def deferred_proxy_check(verified):
    try:
        actual = verify_exit()
    except (RuntimeError, ValueError) as error:
        return {'status': 'failure', 'message': '代理端口 127.0.0.1:' + str(MIXED_PORT) + ' 检测失败：' + str(error)}
    if actual != verified:
        return {'status': 'failure', 'message': '代理端口出口与已验证的静态 IP 不一致，请勿经 127.0.0.1:' +
                str(MIXED_PORT) + ' 使用，建议重新连接。'}
    return {'status': 'ok', 'message': ''}


def deferred_web_check():
    try:
        result = verify_system_phase('system_web_verification', '', time.monotonic() + SYSTEM_VERIFY_TOTAL_SECONDS)
    except RuntimeError as error:
        return {'status': 'failure', 'message': str(error)}
    return {'status': 'warning' if result['warning'] else 'ok', 'message': result['warning']}


def watch_deferred_cancel(started_ns):
    watch_cancel(DATA / DEFERRED_CANCEL_FILE, started_ns)


def watch_cancel(path, started_ns):
    """后台检测进程内的守护线程：发现晚于本进程开始的取消标记即中止全部检测。"""
    while not CANCEL_PROBES.is_set():
        try:
            if path.stat().st_mtime_ns >= started_ns:
                CANCEL_PROBES.set()
                return
        except OSError:
            pass
        time.sleep(0.05)


def cancel_deferred_checks(timeout=2.0):
    """新的网络操作开始前中止仍在运行的后台补充检测，并等待它退出后才改变路由。"""
    return cancel_background(DEFERRED_LOCK_FILE, DEFERRED_CANCEL_FILE, timeout)


def cancel_silent_verify(timeout=1.5):
    """新的网络操作开始前中止在途轻量静默核验，并短时等待其退出。"""
    return cancel_background(SILENT_VERIFY_LOCK_FILE, SILENT_VERIFY_CANCEL_FILE, timeout)


def cancel_node_delays():
    """中止后台节点测速但不等待：它的结果会整轮丢弃，临时内核绑定物理网卡，不影响新连接。"""
    return cancel_background(NODE_DELAY_LOCK_FILE, NODE_DELAY_CANCEL_FILE, 0)


def cancel_background(lock_name, cancel_name, timeout):
    """用文件锁判断是否有在途检测、用取消标记通知；不按 PID 发信号，避免误伤无关进程。"""
    cancel = DATA / cancel_name
    with open(DATA / lock_name, 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            pass
        cancel.touch()
        if timeout <= 0:
            # 不等待时保留标记供对方轮询；之后启动的检测晚于标记时间，不会被误伤。
            return True
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.02)
    cancel.unlink(missing_ok=True)
    return True


def deferred_checks():
    """连接提交后的补充检测：代理端口出口与 Google 网页并行执行。

    只读，不改配置；失败只提示、不回滚。出口以连接事务记录的实测 IP 为准，不接受界面传入。

    :return: 补检结果，线路变化时标记为 stale。
    """
    state = service_status()
    if not state.get('running') or not state.get('tun'):
        raise RuntimeError('独立服务未运行或 TUN 未生效，已跳过连接后的补充检测。')
    preferences = settings()
    verified = preferences.get('last_verified_ip', '')
    if not verified:
        raise RuntimeError('缺少本次连接的实测出口记录，已跳过连接后的补充检测。')

    active_cfg = read_json(DATA / 'active.json', None)
    auto_mode = bool(state.get('auto_relay')) or is_auto_config(active_cfg)
    relay_only = is_relay_only_config(active_cfg)

    # 补检启动前和结束后都要核对线路，防止旧 IP 与新网络的结果混在一起。
    if auto_mode and not auto_exit_matches(state, saved_auto_version(preferences), relay_only):
        return {'deferred_checks': {'status': 'stale', 'ip': '', 'message': '中转线路已变化，请重新检测出口。'}}

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        proxy = executor.submit(deferred_proxy_check, verified)
        web = executor.submit(deferred_web_check)
        results = [proxy.result(), web.result()]

    if auto_mode:
        try:
            after_snap = auto_relay_status()
        except (RuntimeError, OSError, ValueError):
            after_snap = {}

        if not auto_exit_matches(after_snap, state, relay_only):
            return {'deferred_checks': {'status': 'stale', 'ip': '', 'message': '检测期间中转线路已变化，请重新检测出口。'}}

    problems = [result for result in results if result['status'] != 'ok']
    check_status = 'ok' if not problems else ('failure' if any(item['status'] == 'failure' for item in problems) else 'warning')
    if auto_mode and check_status == 'failure':
        notify_recheck_auto_relay()
    return {'deferred_checks': {'status': check_status, 'ip': verified,
                                'message': ' '.join(item['message'] for item in problems if item['message'])}}


def restore_route_exclude_change(backup, info, pending):
    """根据备份还原绕过网段原文，未完成的事务仅撤销自身写入。

    :param backup: Path 类型的备份目录。
    :param info: 备份元数据字典。
    :param pending: 未完成事务的记录字典，主动恢复历史备份时为空。
    :return: 待提交的 RouteExcludeChange，旧备份缺少标记或文件应保留时返回 None。
    """
    has_file = info.get('has_route_exclude_file')
    if not isinstance(has_file, bool):
        return None

    if pending and not pending.get('route_exclude_revision'):
        return None

    current = read_route_exclude_bytes_bounded(route_exclude_file())
    if pending and route_exclude_revision(current) != pending['route_exclude_revision']:
        return None

    # 只有明确记录原文件不存在时才删除，损坏或缺失的备份不能视为空配置。
    if not has_file:
        return RouteExcludeChange(current, None)

    try:
        saved = read_route_exclude_bytes_bounded(backup / ROUTE_EXCLUDE_FILE)
    except ValueError:
        return None

    return RouteExcludeChange(current, saved) if saved is not None else None


def restore():
    """从待恢复记录或上一次备份还原配置，替换或删除网段文件前保留当前原文。

    :return: 恢复后的状态及运行时验证结果。
    """
    pointer = DATA / 'last-backup'
    pending = read_json(DATA / 'pending.json', {})
    if not pointer.exists() and not pending.get('backup'):
        raise ValueError('没有可恢复的配置。')
    backup = Path(pending.get('backup') or pointer.read_text().strip()).resolve()
    if (DATA / 'backups').resolve() not in backup.parents:
        raise ValueError('备份位置不合法。')
    config = read_json(backup / 'active.json', None)
    preferences = read_json(backup / 'settings.json', {})
    backup_subscriptions = read_json(backup / 'subscriptions.json', subscriptions())
    info = read_json(backup / 'info.json', {'running': config is not None})
    route_change = restore_route_exclude_change(backup, info, pending)

    if not info.get('running') or config is None:
        running = known_service_status().get('running')
        route_backup = None

        # 恢复到停止状态不走 transaction。停服或改写配置前，先保留将被覆盖或删除的原文，空文件也要备份。
        if route_change is not None and route_change.before is not None and route_change.before != route_change.after:
            try:
                route_backup = create_backup_directory() / ROUTE_EXCLUDE_FILE
                write_bytes_atomic(route_backup, route_change.before)
            except OSError as error:
                raise RuntimeError('无法备份当前绕过 TUN 网段文件，已取消恢复。') from error

        # 备份期间可能又有外部编辑，停止服务前先复核，实际落盘时 apply 还会再比对。
        if route_change is not None:
            route_change.check_current()

        if running:
            service('stop')

        if config is None:
            (DATA / 'active.json').unlink(missing_ok=True)
        else:
            put_json(DATA / 'active.json', config)
        put_json(DATA / 'settings.json', preferences)
        put_json(DATA / 'subscriptions.json', backup_subscriptions)
        if route_change is not None:
            route_change.apply()

        (DATA / 'pending.json').unlink(missing_ok=True)
        message = '已恢复到服务未启动的状态。'
        if route_backup is not None:
            # 仅网段副本参与历史清理，不替换 last-backup 指向的完整配置。
            prune_backups()
            message += f' 原网段文件已备份至 standalone/{route_backup.relative_to(DATA)}。'

        return {**status(), 'message': message}

    if not is_auto_config(config):
        # 恢复旧手动配置时清理历史保留名；若选中的节点本身已成为保留名则提示重选，不静默切自动。
        groups = config.get('proxy-groups') or []
        desired = (groups[0].get('proxies') or [''])[0] if groups and isinstance(groups[0], dict) else ''
        if not desired or is_reserved_relay_name(desired):
            raise ValueError('备份中选中的中转节点属于当前版本保留名称，无法直接恢复；请重新选择中转节点后再连接。')

        cleaned_proxies = [
            node for node in config.get('proxies', [])
            if isinstance(node, dict) and (node.get('name') == EXIT_NAME or not is_reserved_relay_name(node.get('name')))
        ]
        if not any(node.get('name') == desired for node in cleaned_proxies):
            raise ValueError('备份中选中的中转节点不可恢复，请重新选择中转节点后再连接。')
        config = {**config, 'proxies': cleaned_proxies}

    # 控制令牌属于独立服务；当前版本与备份保持一致，避免恢复时失去连接。
    preferences['controller_secret'] = settings(create=True)['controller_secret']
    config['secret'] = preferences['controller_secret']
    current_subscriptions = subscriptions()
    relay_only_auto = is_auto_config(config) and is_relay_only_config(config)
    expected = '' if relay_only_auto else preferences.get('last_verified_ip', '')

    result = transaction(config, preferences, expected, route_change=route_change,
                         restore_generation=info.get('gateway_generation'),
                         commit=lambda: put_json(DATA / 'subscriptions.json', backup_subscriptions),
                         rollback_commit=lambda: put_json(DATA / 'subscriptions.json', current_subscriptions), recovering=True)
    result['message'] = '已恢复上次配置并验证出口。'
    if preferences.get('sync_timezone') and result.get('ip'):
        timezone, warning = follow_exit_timezone(result['ip'], result if is_auto_config(config) else None)
        result['message'] += warning or ' 系统时区已跟随出口设为 ' + timezone + '。'
    if result.get('ip'):
        reconcile_auto_browser_language_on_verified_ip(result['ip'])
    return connection_reply(result)


# 检查更新：读取 GitHub 最新 Release，下载 dmg 并按 Release 公布的 SHA-256 校验；替换应用由界面完成。
UPDATE_REPO = 'Lucianing/static-exit-manager'
UPDATE_API = f'https://api.github.com/repos/{UPDATE_REPO}/releases/latest'
UPDATE_PAGE = f'https://github.com/{UPDATE_REPO}/releases'
UPDATE_HOSTS = ('github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com')
UPDATE_CHECK_SECONDS = 24 * 3600
UPDATE_MAX_BYTES = 300 * 1024 * 1024
UPDATE_ARCH_ALIASES = {
    'arm64': 'arm64',
    'aarch64': 'arm64',
    'x86_64': 'x86_64',
    'amd64': 'x86_64',
}

def update_arch():
    """返回当前应用运行架构对应的安装包后缀。

    :return: 归一化后的架构标识（'arm64' 或 'x86_64'）。
    :raises RuntimeError: 当前处理器架构不在支持范围内。
    """
    machine = platform.machine().lower()
    arch = UPDATE_ARCH_ALIASES.get(machine)
    if arch is None:
        raise RuntimeError(f'不支持当前处理器架构：{machine or "unknown"}。')

    return arch

def update_asset_filename(version):
    """构造指定版本和当前运行架构对应的 Release 安装包文件名。

    :param version: 不含标签前缀的版本字符串。
    :return: 对应的 DMG 文件名。
    """
    return f'StaticExitManager-{version}-{update_arch()}.dmg'

def release_note_sha256(notes, filename):
    """从发布说明中提取指定安装包的 SHA-256 摘要，避免双包发布时错拿另一架构的校验值。

    :param notes: GitHub Release 正文文本。
    :param filename: 目标安装包文件名。
    :return: 匹配到的小写 64 位 SHA-256 字符串；无法唯一确定时返回 None。
    """
    # 仅采信与目标文件名同行且同行唯一出现的摘要，避免单行并列双架构哈希时误取首项。
    name_pattern = re.compile(rf'(?<![A-Za-z0-9._-]){re.escape(filename)}(?![A-Za-z0-9._-])')
    matched_digests = set()
    for line in notes.splitlines():
        if not name_pattern.search(line):
            continue

        line_digests = {match.lower() for match in re.findall(r'\b([0-9a-fA-F]{64})\b', line)}
        if len(line_digests) > 1:
            return None

        matched_digests.update(line_digests)

    if len(matched_digests) == 1:
        return next(iter(matched_digests))

    if len(matched_digests) > 1:
        return None

    # 正文已点名其他安装包文件名时禁止回退，避免仅标注另一架构摘要时错配。
    mentioned_dmgs = set(
        re.findall(r'(?<![A-Za-z0-9._-])StaticExitManager-[A-Za-z0-9._-]+\.dmg(?![A-Za-z0-9._-])', notes)
    )
    if mentioned_dmgs - {filename}:
        return None

    # 未按文件名标注时，仅当正文全局唯一存在一个摘要才回退采用（兼容旧单包发布说明）。
    unique = {match.lower() for match in re.findall(r'\b([0-9a-fA-F]{64})\b', notes)}
    if len(unique) == 1:
        return next(iter(unique))

    return None

def app_version():
    import plistlib
    try:
        with open(Path(__file__).resolve().parent.parent / 'Info.plist', 'rb') as stream:
            return str(plistlib.load(stream).get('CFBundleShortVersionString', ''))
    except (OSError, ValueError):
        return ''


def version_tuple(value):
    """将应用或发布版本转换为可按段比较的整数元组。

    :param value: 去掉发布标签前缀的版本字符串。
    :return: 一至四段十进制版本号组成的元组。
    :raises ValueError: 版本缺失或含非版本内容。
    """
    # 不能把缺失版本当成 0，也不能截取错误标签中的数字去匹配安装包。
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,3}', value):
        raise ValueError('应用或 GitHub 发布的版本号无效。')

    return tuple(int(part) for part in value.split('.'))

def validate_update_url(url, version, tag=None):
    """核对 GitHub 发布包地址中的仓库、标签和安装包文件名。

    :param url: 发布资产的下载地址字符串。
    :param version: 不含标签前缀的版本字符串。
    :param tag: 检查发布时取得的原始标签字符串，独立下载请求不带此字段。
    :return: 无。
    :raises ValueError: 下载地址与本仓库的目标版本不符。
    """
    # 检查时标签已经过版本比较，下载请求只携带版本号，需要重新校验。
    if tag is None:
        version_tuple(version)

    tags = (tag,) if tag is not None else (version, f'v{version}', f'V{version}')
    filename = update_asset_filename(version)
    if not any(url == f'{UPDATE_PAGE}/download/{item}/{filename}' for item in tags):
        raise ValueError('新版本安装包的 GitHub 下载地址无效。')

def check_update(force=False):
    """按自动检查间隔读取正式发布，只有可下载且可校验的新版才返回安装包信息。

    :param force: 手动检查时传入 True，绕过 24 小时节流。
    :return: 跳过、已是最新或有可用更新的结果字典，有新版时附完整 Markdown 发布说明。
    :raises RuntimeError: 无法获取发布或新版安装包不可用。
    :raises ValueError: 版本号或下载地址无效。
    """
    current = app_version()
    state_path = DATA / 'update-check.json'
    # 手动检查直接查询发布，旧节流记录损坏也不应阻止刷新。
    if not force:
        state = read_json(state_path, {}) or {}
        if time.time() - float(state.get('checked_at', 0)) < UPDATE_CHECK_SECONDS:
            return {'available': False, 'current': current, 'skipped': True}

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(UPDATE_API, headers={'Accept': 'application/vnd.github+json',
                                                          'User-Agent': 'StaticExitManager/' + current})
    release = None
    for _ in range(2):  # 网络偶有抖动，失败时再试一次
        try:
            with opener.open(request, timeout=15) as response:
                release = json.loads(response.read(2 * 1024 * 1024))
            break
        except urllib.error.HTTPError as error:
            # GitHub 已应答：404 表示仓库尚无正式发布，403/429 多为匿名接口限流，重试无益。
            code = error.code
            error.close()
            if code == 404:
                raise RuntimeError('GitHub 上暂无正式发布版本。') from None
            if code in (403, 429):
                raise RuntimeError('GitHub 接口请求次数已达上限，请稍后再试，或在 GitHub 发布页手动查看。') from None
            continue
        except (OSError, ValueError):
            continue

    if release is None:
        raise RuntimeError('无法连接 GitHub 检查更新，请稍后重试。')

    put_json(state_path, {'checked_at': time.time()})
    tag = release.get('tag_name')
    latest = tag[1:] if isinstance(tag, str) and tag.startswith(('v', 'V')) else tag
    page = release.get('html_url') or UPDATE_PAGE
    if version_tuple(latest) <= version_tuple(current):
        return {'available': False, 'current': current, 'latest': latest, 'page': page}

    # 同一发布可以附带多架构或其他版本文件，缺少当前架构的目标包时不能当成已是最新。
    filename = update_asset_filename(latest)
    asset = next((item for item in release.get('assets', []) if item.get('name') == filename), None)
    if asset is None:
        raise RuntimeError(f'新版本缺少安装包 {filename}。')

    url = asset.get('browser_download_url')
    validate_update_url(url, latest, tag)
    size = int(asset.get('size') or 0)
    if size > UPDATE_MAX_BYTES:
        raise RuntimeError('新版本安装包超出 300 MiB 大小限制。')

    # GitHub 未提供合法的资产摘要时，按目标文件名从发布说明中提取对应 SHA-256。
    notes = str(release.get('body') or '')
    digest_match = re.fullmatch(r'sha256:([0-9a-f]{64})', str(asset.get('digest') or ''), re.IGNORECASE)
    sha256 = digest_match.group(1).lower() if digest_match else release_note_sha256(notes, filename)
    if not sha256:
        raise RuntimeError('新版本缺少 SHA-256 校验值，已停止更新。')

    # 弹窗滚动展示完整发布说明，避免截断列表、代码块或行内格式。
    return {'available': True, 'current': current, 'latest': latest, 'notes': notes, 'url': url,
            'sha256': sha256, 'size': size if size > 0 else None, 'page': page}

class UpdateDownloadError(RuntimeError):
    """保留可展示的下载失败分类，避免把重定向地址或底层异常写进事件。"""

    def __init__(self, code, message):
        """绑定流式协议的错误码与界面可展示的原因。

        :param code: 下载失败分类字符串。
        :param message: 不含临时下载地址的错误说明。
        :return: 无。
        """
        super().__init__(message)
        self.code = code

def emit_update_event(task_id, kind, **fields):
    """把一次下载的事件作为独立 JSON 行交给界面。

    :param task_id: 小写 UUID 字符串。
    :param kind: progress、verifying 或 result。
    :param fields: 本阶段的字节计数或结果字段。
    :return: 无。
    """
    event = {'task_id': task_id, 'kind': kind, **fields}
    print(json.dumps(event, ensure_ascii=False), flush=True)

def receive_update(url, stream, task_id, size, sha256):
    """分块接收发布文件，按写入量报告进度，结束时核对可信长度和摘要。

    :param url: 已核对的 HTTPS 发布地址。
    :param stream: 本次任务的无缓冲二进制写入流。
    :param task_id: 下载任务的小写 UUID 字符串。
    :param size: 发布资产的正数字节数或 None。
    :param sha256: 发布信息给出的小写摘要字符串。
    :return: 通过校验的实际字节数。
    :raises UpdateDownloadError: 响应、网络、写入或校验失败。
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, headers={'User-Agent': 'StaticExitManager'})
    digest = hashlib.sha256()
    received = 0
    reported = 0
    last_report = None

    # 60 秒仅限制一次阻塞的网络操作，持续收到数据时可以下载更久。
    try:
        with opener.open(request, timeout=60) as response:
            final = urllib.parse.urlsplit(response.url)
            if final.scheme != 'https' or final.hostname not in UPDATE_HOSTS:
                raise UpdateDownloadError('network', '更新下载被重定向到未知地址。')

            # HTTPResponse.length 会随读取递减，分块传输或没有有效长度时为 None。
            length = response.length or None
            if length and length > UPDATE_MAX_BYTES:
                raise UpdateDownloadError('oversize', '更新文件超出 300 MiB 大小限制。')

            if size and length and length > size:
                raise UpdateDownloadError('length', '更新文件长度与预期不符，请重新下载。')

            total = size or length
            # read1 不等待凑满整个缓冲区，慢速响应的首批字节也能直接展示。
            while chunk := response.read1(64 * 1024):
                if received + len(chunk) > UPDATE_MAX_BYTES:
                    raise UpdateDownloadError('oversize', '更新文件超出 300 MiB 大小限制。')

                if size and received + len(chunk) > size:
                    raise UpdateDownloadError('length', '更新文件长度与预期不符，请重新下载。')

                # 无缓冲写入可能短写，不能把未写完的块记入进度或摘要。
                try:
                    written = stream.write(chunk)
                except OSError:
                    written = 0

                if written != len(chunk):
                    raise UpdateDownloadError('disk', '更新文件写入失败，请检查磁盘空间和写入权限。')

                digest.update(chunk)
                received += written
                if last_report is None or time.monotonic() - last_report >= 0.25:
                    emit_update_event(task_id, 'progress', received=received, total=total)
                    reported = received
                    last_report = time.monotonic()
    except urllib.error.HTTPError as error:
        error.close()
        raise UpdateDownloadError('http', f'下载更新失败（HTTP {error.code}），请稍后重试。') from None
    except http.client.IncompleteRead:
        raise UpdateDownloadError('length', '更新文件下载不完整，请重新下载。') from None
    except (OSError, http.client.HTTPException) as error:
        # 建连超时可能包在 URLError.reason 中，读取超时直接抛出 TimeoutError。
        if isinstance(getattr(error, 'reason', error), TimeoutError):
            raise UpdateDownloadError('timeout', '下载更新超时，请检查网络后重试。') from None

        raise UpdateDownloadError('network', '无法连接更新下载源，请检查网络后重试。') from None

    # read1 遇到定长响应提前结束时也会返回空串。补齐合并间隔内的进度，保留下载中断的展示。
    if total and received < total:
        if received > reported:
            emit_update_event(task_id, 'progress', received=received, total=total)

        raise UpdateDownloadError('length', '更新文件下载不完整，请重新下载。')

    # 校验前立即发送末次写入量，即使上一条进度距今不足 250 ms。
    emit_update_event(task_id, 'verifying', received=received, total=total)

    if not received or (size and received != size) or (length and received != length):
        raise UpdateDownloadError('length', '更新文件长度与预期不符，请重新下载。')

    if digest.hexdigest() != sha256:
        raise UpdateDownloadError('digest', '更新文件 SHA-256 校验失败，请重新下载。')

    return received

def download_update(url, sha256, version, *, task_id, size=None):
    """为本次下载独占创建临时包，校验通过后由调用方发布。

    :param url: 对应版本的 GitHub 正式发布地址。
    :param sha256: 发布信息给出的小写摘要字符串。
    :param version: 无标签前缀的目标版本字符串。
    :param task_id: 流式请求已核对的小写 UUID 字符串。
    :param size: 发布资产的正数字节数或 None。
    :return: 已通过校验的写入字节数字典。
    :raises ValueError: 下载地址与本仓库的目标版本不符。
    :raises UpdateDownloadError: 网络、文件写入或校验失败。
    """
    validate_update_url(url, version)
    if not isinstance(sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', sha256):
        raise UpdateDownloadError('digest', '更新文件缺少有效的 SHA-256 校验值。')

    if type(size) is not int or size <= 0:
        size = None
    if size and size > UPDATE_MAX_BYTES:
        raise UpdateDownloadError('oversize', '更新文件超出 300 MiB 大小限制。')

    target = DATA / 'updates' / f'{task_id}.part'
    try:
        ensure_private_data_dir(DATA)
        ensure_private_data_dir(target.parent)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        # 只有独占创建成功后才可清理此路径，防止误删已存在的同名文件。
        try:
            with os.fdopen(descriptor, 'wb', buffering=0) as stream:
                received = receive_update(url, stream, task_id, size, sha256)

            # Swift 等待唯一成功终态和子进程正常退出后才发布此文件。
            return {'received': received}
        except Exception:
            target.unlink(missing_ok=True)
            raise
    except OSError:
        raise UpdateDownloadError('disk', '无法保存更新文件，请检查磁盘空间和写入权限。') from None

def stream_update(request: dict) -> None:
    """独立处理带 ID 的下载请求，成功和失败均只输出一个结果事件。

    :param request: 含任务 ID、版本、地址、摘要与可选大小的请求字典。
    :return: 无。
    """
    task_id = request.get('task_id')
    try:
        # 拒绝 UUID 的其它书写形式，避免两个任务通过不同字符串指向同一文件。
        if not isinstance(task_id, str) or str(uuid.UUID(task_id)) != task_id:
            raise ValueError('下载任务标识无效。')

        result = download_update(request.get('url'), request.get('sha256'), request.get('version'),
                                 task_id=task_id, size=request.get('size'))
        result['ok'] = True
    except UpdateDownloadError as error:
        result = {'ok': False, 'code': error.code, 'error': str(error)}
    except Exception:
        # HTTP 库抛出的异常可能含签名查询串，未分类错误也不能原样返回。
        result = {'ok': False, 'code': 'network', 'error': '更新下载请求失败，请重新检查更新。'}

    emit_update_event(task_id, 'result', **result)

def stop_for_update() -> dict:
    """在 main 已持有操作锁时为应用更新确认停连，保留配置恢复记录。

    :return: 已明确停止的服务状态字典。
    :raises RuntimeError: 有待恢复配置、服务状态未知或无法确认停连成功。
    """
    # 普通 stop 会清除 pending.json。安装必须等待用户先处理未完成的配置操作。
    if (DATA / 'pending.json').exists():
        raise RuntimeError('请先在主界面处理「上次配置操作尚未恢复完成」，再重试安装。')

    state = service_status()
    if state.get('ok') is True and state.get('state_known') is True and state.get('running') is True:
        # 只有实况表明需要断开时才撤销在途检测，不能在进入操作锁时提前取消。
        cancel_network_background_jobs()
        try:
            service('stop')
        except (RuntimeError, OSError, ValueError) as error:
            raise RuntimeError('停止连接失败，请刷新确认连接状态后重试安装。') from error

        state = service_status()

    # 服务失联时也会返回 running=false；停止请求成功同样需要实况确认。
    if state.get('ok') is not True or state.get('state_known') is not True or state.get('running') is not False:
        raise RuntimeError('无法确认连接已停止，请检查网络服务并刷新状态后重试安装。')

    return {'ok': True, 'state_known': True, 'running': False}

def dispatch(request):
    """分派界面发起的后端任务。

    :param request: 包含操作名和操作参数的字典。
    :return: 对应操作的结果字典。
    """
    op = request['op']
    if op == 'exit_location': return exit_location(request.get('ip'))
    if op == 'set_browser_language':
        return set_browser_language(
            bool(request.get('enabled')),
            request.get('mode'),
            bool(request.get('restart_now')),
            bool(request.get('fail_on_stale_lock')),
        )
    if op == 'flush_browser_language': return flush_browser_language()
    if op == 'set_sync_timezone': return set_sync_timezone(bool(request.get('enabled')), request.get('ip', ''))
    if op == 'deferred_checks': return deferred_checks()
    if op == 'silent_verify': return silent_verify()
    if op == 'prewarm': return prewarm(request.get('id'), request.get('relay'))
    if op == 'status': return status()
    if op == 'check_update': return check_update(bool(request.get('force')))
    if op == 'node_delays': return node_delays(request.get('subscription_uid'), request.get('names'))
    if op == 'list': return {'profiles': profiles()}
    if op == 'save': return save(request['profile'])
    if op == 'delete': return delete_profile(request['id'])
    if op == 'import': return import_csv(request['path'])
    if op == 'import_current':
        imported = import_runtime_proxy(read_json(DATA / 'active.json', {}))
        if not imported:
            raise ValueError('独立服务尚未保存静态出口配置。')
        return {'profiles': profiles(), 'message': '当前静态 IP 已载入库。'}
    if op == 'verify':
        return verify(reselect_fastest=bool(request.get('reselect_fastest')))
    if op in ('start', 'switch'):
        return select_and_apply(request.get('uid'), request.get('id'), request.get('relay'), start=op == 'start')
    if op == 'set_global_static':
        return select_and_apply(profile_id=request.get('id'), relay=request.get('relay'), global_static=bool(request.get('enabled')))
    if op == 'set_whitelist': return set_whitelist(request.get('entries'), request.get('id'), request.get('relay'))

    if op == 'set_relay_only_targets':
        return set_relay_only_targets(request.get('text'))

    if op == 'get_route_exclude':
        return get_route_exclude(bool(request.get('ensure_file')), bool(request.get('running')))

    if op == 'set_route_exclude':
        return set_route_exclude(request.get('text'), request.get('id'), request.get('relay'),
                                 revision=request.get('revision'),
                                 refresh_gateways=bool(request.get('refresh_gateways')))

    if op == 'select_subscription': return choose_subscription(request['uid'])
    if op == 'stop_for_update':
        return stop_for_update()

    if op == 'stop':
        service('stop')
        (DATA / 'pending.json').unlink(missing_ok=True)
        return {**status(), 'message': '独立代理服务已停止。'}
    if op == 'restore': return restore()
    if op == 'migrate': return migrate()
    if op == 'add_subscription': return add_subscription(request.get('name', ''), request['url'])
    if op == 'import_subscription': return import_subscription(request['path'], request.get('name', ''))
    if op == 'update_subscription': return update_subscription(request['uid'])
    if op == 'refresh_subscription_usage': return refresh_subscription_usage(request['uid'])
    if op == 'delete_subscription': return delete_subscription(request['uid'])
    raise ValueError('未知操作。')

def cancel_network_background_jobs() -> None:
    """按现有重载顺序取消测速、延后检查和静默核验，无返回值。"""
    cancel_node_delays()

    # 检测进程退出后再改变路由，防止旧检测结果写回新配置。
    cancel_deferred_checks()
    cancel_silent_verify()

def require_no_install_handoff() -> None:
    """在配置操作锁内检查更新交接是否仍在进行。

    :return: 没有交接或仅余未消费的回执时正常返回。
    :raises RuntimeError: 安装进程仍独占交接记录，本次不能改变连接。
    """
    # 预检先发布加锁记录，再争用配置操作锁。探测后仍持有配置操作锁，停连不会越过本次操作。
    try:
        descriptor = os.open(DATA / 'updates' / 'install.json', os.O_RDONLY | os.O_SHLOCK | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    except BlockingIOError:
        raise RuntimeError('正在安装应用更新，请等待安装结束后再操作连接。') from None

    os.close(descriptor)

def main():
    """从标准输入读取请求，下载独立输出事件，其余操作返回单个 JSON，无返回值。"""
    try:
        request = json.load(sys.stdin)
    except ValueError as error:
        print(json.dumps({'ok': False, 'error': str(error)}, ensure_ascii=False))
        return

    # 下载的目录写入错误也要按事件协议返回，不占用配置事务锁或追加普通响应。
    if isinstance(request, dict) and request.get('op') == 'download_update':
        return stream_update(request)

    try:
        DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
        # 只读的补充检测不占用连接操作锁，避免后台检测期间阻塞用户的下一步操作。
        if request.get('op') in BACKGROUND_OPS:
            lock_name, cancel_name, busy, cancelled = BACKGROUND_OPS[request['op']]
            with open(DATA / lock_name, 'a') as background:
                try:
                    fcntl.flock(background, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise RuntimeError(busy) from None
                # 持锁后才记录开始时间：此前针对其它检测的取消标记不会误伤本次。
                threading.Thread(target=watch_cancel, args=(DATA / cancel_name, time.time_ns()), daemon=True).start()
                try:
                    result = {'ok': True, **dispatch(request)}
                except (RuntimeError, ValueError) as error:
                    result = {'ok': False, 'error': str(error)}
                if CANCEL_PROBES.is_set():
                    # silent_verify 契约固定返回 ok=True；已落盘的 ok 结果不能被取消标记覆盖。
                    if request.get('op') != 'silent_verify':
                        result = {'ok': False, 'error': cancelled}
                    elif not (result.get('ok') and result.get('status') == 'ok'):
                        result = {'ok': True, 'status': 'cancelled', 'deferred_checks_pending': False}
            print(json.dumps(result, ensure_ascii=False))
            return
        if request.get('op') == 'flush_browser_language':
            result = {'ok': True, **flush_browser_language_with_bounded_lock()}
            print(json.dumps(result, ensure_ascii=False))
            return
        if request.get('op') in ('exit_location', 'prewarm', 'check_update', 'get_route_exclude'):
            result = {'ok': True, **dispatch(request)}
            print(json.dumps(result, ensure_ascii=False))
            return
        with (LIBRARY / 'operation.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('另一个操作正在进行，请稍后重试。') from None

            # 仅走中转名单只在实际热重载时撤销后台检测，交接期间仍需在分派前拒绝该请求。
            op = request.get('op')
            if op in NETWORK_OPS or op == 'set_relay_only_targets':
                require_no_install_handoff()

            if op in NETWORK_OPS:
                cancel_network_background_jobs()
            elif op in ('verify', 'set_sync_timezone'):
                # 手动重检与时区开关切换前先中止在途静默核验，避免并发写盘或反写已关闭的时区。
                cancel_silent_verify()
            result = {'ok': True, **dispatch(request)}
    except (RuntimeError, ValueError) as error:
        result = {'ok': False, 'error': str(error)}
    except Exception:
        result = {'ok': False, 'error': '本机数据或组件不可用，请检查安装并刷新。'}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
