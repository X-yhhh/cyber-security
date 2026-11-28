#!/usr/bin/env python3
"""V2-1.1 / ML-4：CSE-CIC-IDS2018 受害主机 L2 只测试集的登记、提取、关联与封存。

原件只读、产物排他创建，只落在忽略的 .cache/artifacts。只解析 CNS2022 CSV 的
五元组、时间与标签列；官方特征列不进入数据集。本脚本不加载模型、不计算分数、
不选阈值；封存后的 sealed-test 只能经 scripts/p6/evaluate.py 的 L2 登记读取一次。

标签沿用 host-guard-label/2 的六档顺序（数据与模型方案 3.2），按 CSE2018 拓扑替换
两处数据集常量：第 3 档“来源不明”改为官方 Table 2 登记的攻击机地址（内网与公网
地址都算），第 4 档的内部网段改为 172.31.0.0/16。L2 没有网页补充（第 5 档）。
"""
import argparse
import collections
import csv
import hashlib
import ipaddress
import json
import os
import sqlite3
import subprocess
import uuid
from pathlib import Path

from multiclass_common import (CLASS_VERSION, CLASSES, LABEL_VERSION, applicable, controlled_root,
    create, defective, digest, endpoint, line, micros, model_input, rows, tuple_key, write_json)

PLAN = 'v2-1-1-l2-cse2018-20261128-v1'
SOURCE_VERSION = 'CNS2022-CSECICIDS2018-improved'
EXTRACTOR_SHA256 = 'f29656c837d4aeb64b69366aa57d0caa60fc7a1998842b6deb81bb79e1fce264'
INTERNAL = ipaddress.ip_network('172.31.0.0/16')
# 官方 Table 2（2026-11-28 另存页面 SHA-256 c1258503…）：单机攻击机的内网地址与 Valid IP、DDoS 攻击机组。
ATTACKERS = frozenset((
    '172.31.70.4', '18.221.219.4', '172.31.70.6', '13.58.98.64', '172.31.70.46', '18.219.211.138',
    '172.31.70.8', '18.217.165.70', '172.31.70.23', '13.59.126.31', '172.31.70.16', '18.219.193.20',
    '18.218.115.60', '18.219.9.1', '18.219.32.43', '18.218.55.126', '52.14.136.135', '18.219.5.43',
    '18.216.200.189', '18.218.229.235', '18.218.11.51', '18.216.24.42'))
# CNS2022 CSE2018 原始标签名 → 五类（数据与模型方案第 1 节 L2 列）；Attempted 与其余类型不在此表即排除。
MAPPING = {
    'FTP-BruteForce': 'brute_force', 'SSH-BruteForce': 'brute_force',
    'DoS GoldenEye': 'dos_flood', 'DoS Hulk': 'dos_flood', 'DDoS-LOIC-HTTP': 'dos_flood', 'DDoS-HOIC': 'dos_flood',
    'DoS Slowloris': 'dos_slow', 'DoS SlowHTTPTest': 'dos_slow',
}
# 官方 Table 2 的当地时间时段，以 CNS2022 标签名书写（官方写法见右侧注释）。
SCHEDULE = (
    ('FTP-BruteForce', 'Wednesday-14-02-2018', '10:32', '12:09'),
    ('SSH-BruteForce', 'Wednesday-14-02-2018', '14:01', '15:31'),    # SSH-Bruteforce
    ('DoS GoldenEye', 'Thursday-15-02-2018', '09:26', '10:09'),      # DoS-GoldenEye
    ('DoS Slowloris', 'Thursday-15-02-2018', '10:59', '11:40'),      # DoS-Slowloris
    ('DoS SlowHTTPTest', 'Friday-16-02-2018', '10:12', '11:08'),     # DoS-SlowHTTPTest
    ('DoS Hulk', 'Friday-16-02-2018', '13:45', '14:19'),             # DoS-Hulk
    ('DDoS-LOIC-HTTP', 'Tuesday-20-02-2018', '10:12', '11:17'),      # DDoS attacks-LOIC-HTTP
    ('DDoS-LOIC-UDP', 'Tuesday-20-02-2018', '13:13', '13:32'),
    ('DDoS-LOIC-UDP', 'Wednesday-21-02-2018', '10:09', '10:43'),     # DDOS-LOIC-UDP
    ('DDoS-HOIC', 'Wednesday-21-02-2018', '14:05', '15:05'),         # DDOS-HOIC
)
DATES = {'Wednesday-14-02-2018': '2018-02-14', 'Thursday-15-02-2018': '2018-02-15',
         'Friday-16-02-2018': '2018-02-16', 'Tuesday-20-02-2018': '2018-02-20',
         'Wednesday-21-02-2018': '2018-02-21'}
# 官方当地时间为 UTC−4：CNS2022（UTC）每个纳入攻击的首包时间跨度都落在官方时段 +4 小时的 ±1 分钟内
# （inputs/label-summary.json）。官方只到分钟，前后各放宽 5 分钟；只依据标签时间确定，与模型无关。
OFFSET_US = 4 * 3600 * 1000000
WINDOW_MARGIN_US = 300 * 1000000

# 视角：(日期键, 相对 --raw 的 PCAP, 期望 SHA-256, 本机地址, 原件 SHA-256 或 None)。
# 派生件来自 capture_prefix.py（p2-complete-record-prefix-v1），原件最后一条记录不完整。
VIEWS = {
    'wednesday14': ('Wednesday-14-02-2018', 'v2/cse2018/Wednesday-14-victim-172.31.69.25-complete-records.pcap',
                    '7fc8442ebf996dc065bbbad3cfb6a9bcde247b58cb8e459fca144a1bbf607394', '172.31.69.25',
                    '008f18cce0ff420ce013eba6d97ae0b974f36028a0707a977f78d4bfd7f48afc'),
    'thursday15': ('Thursday-15-02-2018', 'p2/cic2018/thursday-victim-complete-records.pcap',
                   'e014495a36764d766b5812b126c9c3f7f18795343dbc79ee07d0073585d64e53', '172.31.69.25',
                   '5c6f52774e23c91e35cb485f65ad4addff285c8045e740912bd4113fbc7ce3ed'),
    'friday16-part1': ('Friday-16-02-2018', 'v2/cse2018/Friday-16-victim-172.31.69.25-part1.pcap',
                       'd96c91d69a15122c1766b614f540b442f62a57cc7ce29e0c34294e7d2b05dc35', '172.31.69.25', None),
    'friday16-part2': ('Friday-16-02-2018', 'v2/cse2018/Friday-16-victim-172.31.69.25-part2.pcap',
                       '30719ee5200bd389ea41775793041016ab915ce939fa5380fdde1701663fd097', '172.31.69.25', None),
    'tuesday20': ('Tuesday-20-02-2018', 'v2/cse2018/Tuesday-20-victim-172.31.69.25-complete-records.pcap',
                  '6fe41a7e92ead198569b6bb3aaa9c8ffdc31197ac78ff351c73e4bfa94b0ffc7', '172.31.69.25',
                  'e71abbde17f49a605ee647a1cce5678e06d5da6f48b4515e22c45ea9738b1680'),
    'wednesday21-part1': ('Wednesday-21-02-2018', 'v2/cse2018/Wednesday-21-victim-172.31.69.28-part1.pcap',
                          'fcd68c7827617fd76986ba7f332043990e22ed4e4662533c55fb6b7ca67ce196', '172.31.69.28', None),
    'wednesday21-part2': ('Wednesday-21-02-2018', 'v2/cse2018/Wednesday-21-victim-172.31.69.28-part2-complete-records.pcap',
                          'd8ed447026947cf5426cfe5863b8a30c31edb4f16a52f417acb987f407590b89', '172.31.69.28',
                          '5fc92e117c06685c31bfd6781da429be7132553a081e37d90435911a56b38958'),
}
LABEL_FILES = {
    'Wednesday-14-02-2018': ('v2/cse2018/cns2022-Wednesday-14-02-2018.csv',
                             '4ceed4ba26973004e3a86ae0c57d6a4ddd9742f1b222f44209cd7c1c48618fdb'),
    'Thursday-15-02-2018': ('p2/cic2018/thursday.csv',
                            'a4be06a9776310dee18e3dae93d6dfef385e8d61db2e1775fc4c104ba0ee09cb'),
    'Friday-16-02-2018': ('v2/cse2018/cns2022-Friday-16-02-2018.csv',
                          'a16b76a454a25fa4fd84c320f32e3164b22c09f537be3e77450ddeb2168a7622'),
    'Tuesday-20-02-2018': ('v2/cse2018/cns2022-Tuesday-20-02-2018.csv',
                           '2c4cead8541ea84e6ef3be19c7fc1c61371c065bd3d3636a12f397bb1e9c22f0'),
    'Wednesday-21-02-2018': ('v2/cse2018/cns2022-Wednesday-21-02-2018.csv',
                             'e41d41605d8ad0138eff538e3814621ae56185eea534c8e4929794f790c4d5f1'),
}
VICTIMS = {'Wednesday-14-02-2018': '172.31.69.25', 'Thursday-15-02-2018': '172.31.69.25',
           'Friday-16-02-2018': '172.31.69.25', 'Tuesday-20-02-2018': '172.31.69.25',
           'Wednesday-21-02-2018': '172.31.69.28'}
COLUMNS = ('Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol', 'Timestamp', 'Label', 'Attempted Category')


def internal(address):
    return ipaddress.ip_address(address) in INTERNAL


def register(args):
    """核对每个输入的字节与 SHA-256；派生件同时核对其来源记录指向登记原件。"""
    root = controlled_root(args.run)
    target = root / 'inputs' / 'registry.json'
    target.parent.mkdir(exist_ok=True, mode=0o700)
    if target.exists():
        raise ValueError('登记已存在')
    pcaps, labels = [], []
    for view, (day, relative, expected, local, source) in VIEWS.items():
        path = args.raw / relative
        actual = digest(path)['sha256']
        if actual != expected:
            raise ValueError('PCAP 哈希不符: ' + view)
        item = {'view': view, 'day': day, 'path': relative, 'bytes': path.stat().st_size,
                'sha256': actual, 'localAddress': local}
        if source:
            record = json.loads(path.with_name(path.name + '.derivation.json').read_text())
            if (record['version'] != 'p2-complete-record-prefix-v1' or record['sourceSha256'] != source
                    or record['derivativeSha256'] != actual or record['truncationReason'] != 'incomplete_final_packet'):
                raise ValueError('派生件来源记录不符: ' + view)
            item['derivation'] = {key: record[key] for key in ('sourceSha256', 'sourceBytes', 'completeRecords',
                'discardedTailBytes', 'truncationReason', 'lastCompleteTimestampUs')}
        pcaps.append(item)
        print(json.dumps({'registered': view}), flush=True)
    for day, (relative, expected) in LABEL_FILES.items():
        path = args.raw / relative
        actual = digest(path)['sha256']
        if actual != expected:
            raise ValueError('标签 CSV 哈希不符: ' + day)
        labels.append({'day': day, 'path': relative, 'bytes': path.stat().st_size, 'sha256': actual})
    pages = {}
    for path in sorted(Path(args.license).glob('*')):
        pages[path.name] = digest(path)['sha256']
    write_json(target, {'plan': PLAN, 'pcaps': pcaps, 'labels': labels, 'labelVersion': SOURCE_VERSION,
        'allowedColumns': list(COLUMNS), 'timezone': 'UTC (verified against PCAP first-packet times in join)',
        'license': {'source': 'https://www.unb.ca/cic/datasets/ids-2018.html',
            'registry': 'https://registry.opendata.aws/cse-cic-ids2018/',
            'terms': 'Redistribution and mirroring permitted; cite the dataset and the AWS registry page',
            'citation': 'Sharafaldin, Lashkari and Ghorbani, ICISSP 2018',
            'correctedLabels': 'https://intrusion-detection.distrinet-research.be/CNS2022/',
            'correctedCitation': 'Liu, Engelen, Lynar, Essam and Joosen, Error Prevalence in NIDS datasets: '
                                 'A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018, IEEE CNS 2022',
            'savedPagesSha256': pages},
        'attackerAddresses': sorted(ATTACKERS), 'internalNetwork': str(INTERNAL),
        'modelFits': 0, 'scoresComputed': False})


def index(args):
    """只索引 TCP 且一端为当天受害主机的 CSV 行；全量行只计标签分布。"""
    root = controlled_root(args.run)
    target = root / 'inputs' / 'cns.sqlite'
    if target.exists():
        raise ValueError('标签索引已存在')
    conn = sqlite3.connect(target)
    os.chmod(target, 0o600)
    conn.execute('CREATE TABLE labels(day TEXT, tupleKey TEXT, startUs INTEGER, rawLabel TEXT, '
                 'src TEXT, sport INTEGER, dst TEXT, dport INTEGER, csvRow INTEGER, attempted TEXT)')
    summary = {}
    for day, (relative, expected) in LABEL_FILES.items():
        victim = VICTIMS[day]
        counts, victim_counts = collections.Counter(), collections.Counter()
        spans = {}
        buffer = []
        with (args.raw / relative).open(encoding='utf-8-sig', newline='') as stream:
            reader = csv.reader(stream)
            header = next(reader)
            position = {name: header.index(name) for name in COLUMNS}
            for number, record in enumerate(reader, 2):
                raw = record[position['Label']]
                counts[raw] += 1
                src, dst = record[position['Src IP']], record[position['Dst IP']]
                if victim not in (src, dst):
                    continue
                if record[position['Protocol']] != '6':
                    victim_counts['non_tcp:' + raw] += 1
                    continue
                victim_counts[raw] += 1
                sport, dport = int(record[position['Src Port']]), int(record[position['Dst Port']])
                first = micros(record[position['Timestamp']])
                if raw != 'BENIGN':
                    low, high, total = spans.get(raw, (first, first, 0))
                    spans[raw] = (min(low, first), max(high, first), total + 1)
                buffer.append((day, tuple_key(6, (src, sport), (dst, dport)), first, raw, src, sport,
                               dst, dport, number, record[position['Attempted Category']]))
                if len(buffer) == 20000:
                    conn.executemany('INSERT INTO labels VALUES(?,?,?,?,?,?,?,?,?,?)', buffer)
                    buffer.clear()
        conn.executemany('INSERT INTO labels VALUES(?,?,?,?,?,?,?,?,?,?)', buffer)
        conn.commit()
        summary[day] = {'allRows': dict(counts), 'victimTcpRows': dict(victim_counts),
                        'victimAttackFirstUs': {raw: {'firstUs': low, 'lastUs': high, 'rows': total}
                                                for raw, (low, high, total) in sorted(spans.items())}}
        print(json.dumps({'indexed': day, 'victimTcpRows': sum(victim_counts.values())}), flush=True)
    conn.execute('CREATE INDEX association ON labels(day, tupleKey, startUs)')
    conn.commit()
    conn.close()
    write_json(root / 'inputs' / 'label-summary.json', {'plan': PLAN, 'days': summary,
                                                        'indexSha256': digest(target)['sha256']})


def extract(args):
    root = controlled_root(args.run)
    day, relative, expected, local, _ = VIEWS[args.view]
    key_path = root / 'configs/peer-key.bin'
    if not key_path.exists():
        with os.fdopen(os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(os.urandom(32))
    if key_path.stat().st_size != 32:
        raise ValueError('受控 HMAC 密钥长度不符')
    binary = root / 'bin/guardextract'
    if digest(binary)['sha256'] != EXTRACTOR_SHA256:
        raise ValueError('提取器不是 L1 冻结版本')
    output = root / 'extract' / args.view
    if output.exists():
        raise ValueError('视角输出已存在，不覆盖')
    output.mkdir(mode=0o700, parents=True)
    config = root / 'configs' / (args.view + '.json')
    write_json(config, {**{name: str(uuid.uuid4()) for name in ('assetId', 'sensorId', 'bootId', 'captureScopeId')},
                        'localAddresses': [local], 'secretFile': str(key_path), 'keyEpoch': 1})
    subprocess.run([str(binary), '-config', str(config), '-pcap', str(args.raw / relative),
                    '-out', str(output / 'observations.jsonl'), '-ledger', str(output / 'ledger.jsonl'),
                    '-report', str(output / 'extraction.json')], check=True)
    report = json.loads((output / 'extraction.json').read_text())
    if report['pcapSha256'] != expected or report['binarySha256'] != EXTRACTOR_SHA256:
        raise ValueError('提取摘要与登记不符')
    print(json.dumps({'extracted': args.view, 'observations': report['stats']['observations'],
                      'seconds': report['elapsedSeconds']}), flush=True)


def decide(matches, peer, excluded_window):
    """label/2 六档在 CSE2018 上的取值；冲突与不明来源一律排除（fail-closed）。"""
    labels = {row['rawLabel'] for row in matches}
    if len(labels) > 1:
        return None, 'association_conflict', 'ambiguous'
    raw = next(iter(labels), None)
    if raw in MAPPING:
        return MAPPING[raw], None, 'publisher_documented'
    if raw and raw != 'BENIGN':
        return None, 'attempted' if 'Attempted' in raw else 'excluded_attack_type', 'ambiguous'
    if peer in ATTACKERS:
        return None, 'unmatched_attacker_source', 'ambiguous'
    if excluded_window:
        return None, 'excluded_host_time_window', 'ambiguous'
    if internal(peer):
        return 'normal', None, 'publisher_documented'
    return None, 'external_or_unassociated', 'ambiguous'


def windows(day):
    """官方 Table 2 的分钟级时段换算为 UTC 微秒，前后各放宽 WINDOW_MARGIN_US。"""
    result = []
    for raw, date, start, end in SCHEDULE:
        if date != day:
            continue
        low, high = (micros(f'{DATES[day]}T{value}:00+00:00') + OFFSET_US for value in (start, end))
        result.append({'rawLabel': raw, 'startUs': low - WINDOW_MARGIN_US,
                       'endUs': high + 60 * 1000000 + WINDOW_MARGIN_US, 'excluded': raw not in MAPPING,
                       'activityId': f'{day}:{raw}:{low}', 'published': [start, end]})
    return result


def associate(conn, day, key, first, tolerance):
    candidates = conn.execute('SELECT startUs,rawLabel,csvRow FROM labels '
        'WHERE day=? AND tupleKey=? AND startUs BETWEEN ? AND ?',
        (day, key, first - tolerance, first + tolerance)).fetchall()
    return [{'startUs': row[0], 'rawLabel': row[1], 'csvRow': row[2], 'deltaUs': first - row[0]}
            for row in candidates]


def join(args):
    root = Path(args.run)
    view = root / 'extract' / args.view
    day, _, expected, address, _ = VIEWS[args.view]
    conn = sqlite3.connect(f'file:{root / "inputs/cns.sqlite"}?mode=ro', uri=True)
    extraction = json.loads((view / 'extraction.json').read_text())
    if extraction['pcapSha256'] != expected or extraction['status'] != 'completed':
        raise ValueError('提取摘要与登记不符')
    tail = None
    derivation = Path(args.raw) / VIEWS[args.view][1]
    derivation = derivation.with_name(derivation.name + '.derivation.json')
    if derivation.exists():
        # 派生件在最后一条完整记录处截止：触及该时刻的连接可能被截断，整条排除。
        tail = json.loads(derivation.read_text())['lastCompleteTimestampUs']
    intervals = windows(day)
    parents = {}
    for obs, entry in zip(rows(view / 'observations.jsonl'), rows(view / 'ledger.jsonl'), strict=True):
        if obs['observationId'] != entry['observationId']:
            raise ValueError('观察与旁路账本错位')
        if not applicable(obs):
            continue
        local, peer = endpoint(entry['Endpoints']['Local']), endpoint(entry['Endpoints']['Peer'])
        if local[0] != address:
            raise ValueError('本机端点与视角不符')
        first, last = micros(entry['First']), micros(entry['Last'])
        item = parents.setdefault(obs['parentConnectionId'], {'parentConnectionId': obs['parentConnectionId'],
            'local': local, 'peer': peer, 'tupleKey': tuple_key(6, local, peer), 'startUs': first,
            'endUs': last, 'snapshots': 0, 'cleanSnapshots': 0, 'qualityReasons': collections.Counter()})
        if item['tupleKey'] != tuple_key(6, local, peer):
            raise ValueError('同 parent 端点变化')
        item['startUs'], item['endUs'] = min(item['startUs'], first), max(item['endUs'], last)
        item['snapshots'] += 1
        item['cleanSnapshots'] += not defective(obs)
        item['qualityReasons'].update(key for key, value in obs['quality'].items() if value is True)
    counts, deltas, unmatched = collections.Counter(), collections.Counter(), collections.Counter()
    matched_rows, labels = set(), []
    for item in parents.values():
        matches = associate(conn, day, item['tupleKey'], item['startUs'], args.tolerance_us)
        peer = item['peer'][0]
        intersect = [w for w in intervals if w['excluded'] and item['startUs'] <= w['endUs'] + 30000000
                     and item['endUs'] >= w['startUs'] - 30000000]
        label, exclusion, tier = decide(matches, peer, bool(intersect))
        raw = matches[0]['rawLabel'] if matches else None
        activity = None
        if label and label != 'normal':
            schedule = [w for w in intervals if w['rawLabel'] == raw
                        and w['startUs'] <= item['startUs'] <= w['endUs']]
            if len(schedule) != 1:
                label, exclusion, tier = None, 'attack_outside_publisher_window', 'ambiguous'
            else:
                activity = schedule[0]['activityId']
        if label == 'normal':
            activity = f'{day}:normal:internal'
        if matches:
            counts['associated'] += 1
            deltas.update(str(abs(match['deltaUs'])) for match in matches)
            matched_rows.update(match['csvRow'] for match in matches)
        else:
            counts['unassociated'] += 1
            nearest = conn.execute('SELECT min(abs(startUs-?)) FROM labels WHERE day=? AND tupleKey=?',
                                   (item['startUs'], day, item['tupleKey'])).fetchone()[0]
            unmatched['tuple_absent' if nearest is None else 'first_time_outside_tolerance'] += 1
        if label and tail is not None and item['endUs'] >= tail - 1000000:
            label, exclusion = None, 'capture_tail_truncated'
        if label and not item['cleanSnapshots']:
            label, exclusion = None, 'all_snapshots_quality_defective'
        item.update({'day': day, 'view': args.view, 'label': label, 'exclusionReason': exclusion,
            'evidenceTier': tier, 'activityId': activity, 'originalScenario': raw,
            'associationCount': len(matches), 'excludedWindows': [w['activityId'] for w in intersect],
            'labelRuleVersion': LABEL_VERSION, 'classMappingVersion': CLASS_VERSION,
            'l2LabelProfile': PLAN, 'sourceVersion': SOURCE_VERSION, 'sourceHash': extraction['pcapSha256'],
            'physicalConnectionId': hashlib.sha256((extraction['pcapSha256'] + item['tupleKey'] + ':'
                                                    + str(item['startUs'])).encode()).hexdigest()})
        counts[label or exclusion] += 1
        labels.append(item)
    with create(view / 'labels.jsonl') as stream:
        for item in sorted(labels, key=lambda row: (row['startUs'], row['parentConnectionId'])):
            line(stream, item)
    # 只统计 CSV 攻击行的覆盖原因，不把未覆盖行制造成样本。
    parent_keys = {item['tupleKey'] for item in parents.values()}
    bounds = (min((item['startUs'] for item in parents.values()), default=0),
              max((item['endUs'] for item in parents.values()), default=0))
    coverage = collections.Counter()
    for number, raw, first, key in conn.execute(
            "SELECT csvRow,rawLabel,startUs,tupleKey FROM labels WHERE day=? AND dst=? AND rawLabel != 'BENIGN'",
            (day, address)):
        if raw not in MAPPING or not bounds[0] <= first <= bounds[1]:
            continue
        coverage[raw + ':totalCsv'] += 1
        coverage[raw + (':associatedCsv' if number in matched_rows else
                        ':unmatched_first_time' if key in parent_keys else ':no_inbound_parent')] += 1
    report = {'plan': PLAN, 'view': args.view, 'toleranceUs': args.tolerance_us, 'parentConnections': len(parents),
        'counts': dict(counts), 'timeDeltaHistogramUs': dict(deltas), 'unmatchedReasons': dict(unmatched),
        'attackCsvCoverage': dict(coverage), 'publisherWindows': intervals, 'captureTailUs': tail,
        'qualityPolicy': 'exclude defective snapshots; retain parent if at least one clean snapshot; no imputation',
        'labelsSha256': digest(view / 'labels.jsonl')['sha256'],
        'extractorReportSha256': digest(view / 'extraction.json')['sha256']}
    write_json(view / 'association.json', report)
    print(json.dumps({key: report[key] for key in ('view', 'parentConnections', 'counts', 'unmatchedReasons',
                                                    'attackCsvCoverage')}), flush=True)


def capped(items, cap):
    """每个活动按 physicalConnectionId 的 SHA-256 序确定性取样，与分数和特征无关。"""
    groups = collections.defaultdict(list)
    for item in items:
        groups[item['activityId']].append(item)
    kept, dropped = [], collections.Counter()
    for activity, members in sorted(groups.items()):
        ordered = sorted(members, key=lambda row: row['physicalConnectionId'])
        kept.extend(ordered[:cap])
        if len(ordered) > cap:
            dropped[activity] = len(ordered) - cap
    return kept, dropped


def freeze(args):
    """封存 L2 只测试集；之后本阶段不再打开 sealed-test，评价只经 P6 登记一次。"""
    root = Path(args.run)
    target = root / 'frozen'
    if target.exists():
        raise ValueError('L2 已封存')
    registry = root / 'inputs/registry.json'
    review = json.loads((root / 'evidence/pre-freeze-review.json').read_text())
    if review.get('status') != 'passed' or review.get('plan') != PLAN:
        raise ValueError('封存前核对未通过')
    views, eligible, exclusions = sorted(VIEWS), [], collections.Counter()
    quality = collections.defaultdict(collections.Counter)
    for view in views:
        folder = root / 'extract' / view
        association = json.loads((folder / 'association.json').read_text())
        if digest(folder / 'association.json')['sha256'] != review['associationSha256'][view]:
            raise ValueError('已核对视角变化: ' + view)
        for name, expected in (('labels.jsonl', association['labelsSha256']),
                               ('observations.jsonl', json.loads((folder / 'extraction.json').read_text())['observationsSha256'])):
            if digest(folder / name)['sha256'] != expected:
                raise ValueError('封存输入哈希变化: ' + view + '/' + name)
        for item in rows(folder / 'labels.jsonl'):
            scenario = item['originalScenario'] if item['label'] and item['label'] != 'normal' else item['label']
            if item['label'] or item['exclusionReason'] == 'all_snapshots_quality_defective':
                quality[f"{item['day']}:{scenario or item['originalScenario']}"]['clean' if item['label'] else 'defective'] += 1
            if item['label']:
                eligible.append(item)
            else:
                exclusions[item['exclusionReason']] += 1
    by_identity = collections.defaultdict(list)
    for item in eligible:
        by_identity[item['physicalConnectionId']].append(item)
    unique = [items[0] for items in by_identity.values() if len(items) == 1]
    exclusions['ambiguous_physical_identity'] += sum(len(items) for items in by_identity.values() if len(items) > 1)
    kept, dropped = capped(unique, args.cap)
    exclusions['activity_sample_cap'] += sum(dropped.values())
    selected = {item['parentConnectionId']: item for item in kept}
    test = controlled_root(target / 'sealed-test')
    connections, snapshots = collections.Counter(), collections.Counter()
    activities = collections.Counter()
    with create(test / 'dataset.jsonl') as dataset:
        for view in views:
            for obs in rows(root / 'extract' / view / 'observations.jsonl'):
                item = selected.get(obs['parentConnectionId'])
                if not item or item['view'] != view or not applicable(obs) or defective(obs):
                    continue
                line(dataset, {'parentConnectionId': item['parentConnectionId'],
                    'physicalConnectionId': item['physicalConnectionId'], 'observationId': obs['observationId'],
                    'profile': obs['profile'], 'label': item['label'], 'activityId': item['activityId'],
                    'evidenceTier': item['evidenceTier'], 'websiteSupplement': False, 'input': model_input(obs)})
                snapshots[item['label']] += 1
    for item in kept:
        connections[item['label']] += 1
        activities[item['activityId']] += 1
    extractor = {json.loads((root / 'extract' / view / 'extraction.json').read_text())['binarySha256'] for view in views}
    if extractor != {EXTRACTOR_SHA256}:
        raise ValueError('提取器版本不一致')
    manifest = {'plan': PLAN, 'stage': 'V2-1.1', 'datasetRole': 'L2_test_only',
        'contractVersion': 'host-guard/5.0.0-rc.2', 'labelRuleVersion': LABEL_VERSION,
        'classMappingVersion': CLASS_VERSION, 'classOrder': list(CLASSES), 'candidateOnly': True,
        'modelFits': 0, 'scoresComputed': False, 'trainingAllowed': False, 'finalTestRead': False,
        'maxEvaluations': 1, 'allowedEvaluationIds': [args.evaluation_id],
        'connectionCounts': dict(connections), 'snapshotCounts': dict(snapshots),
        'activityConnectionCounts': dict(sorted(activities.items())), 'activitySampleCap': args.cap,
        'activitySampleDropped': dict(sorted(dropped.items())), 'qualityCoverage': {key: dict(value) for key, value in sorted(quality.items())},
        'exclusions': dict(exclusions), 'binarySha256': EXTRACTOR_SHA256,
        'datasetSha256': digest(test / 'dataset.jsonl')['sha256'], 'registrySha256': digest(registry)['sha256'],
        'labelIndexSha256': digest(root / 'inputs/cns.sqlite')['sha256'],
        'preFreezeReviewSha256': digest(root / 'evidence/pre-freeze-review.json')['sha256'],
        'associationReports': {view: review['associationSha256'][view] for view in views},
        'preparationSourceSha256': {path.name: digest(path)['sha256'] for path in
                                    (Path(__file__), Path(__file__).with_name('multiclass_common.py'))},
        'limitations': review['limitations']}
    write_json(target / 'manifest.json', manifest)
    with create(target / 'test-access.jsonl') as stream:
        line(stream, {'event': 'sealed_after_preparation', 'stage': 'V2-1.1', 'testRead': False,
                      'sha256': manifest['datasetSha256']})
    os.chmod(test / 'dataset.jsonl', 0o400)
    print(json.dumps({'frozen': str(target), 'connections': dict(connections), 'snapshots': dict(snapshots),
                      'sha256': manifest['datasetSha256']}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', required=True, type=Path)
    parser.add_argument('--raw', type=Path)
    commands = parser.add_subparsers(dest='command', required=True)
    registration = commands.add_parser('register')
    registration.add_argument('--license', required=True)
    commands.add_parser('index')
    extraction = commands.add_parser('extract')
    extraction.add_argument('--view', choices=sorted(VIEWS), required=True)
    labeling = commands.add_parser('join')
    labeling.add_argument('--view', choices=sorted(VIEWS), required=True)
    labeling.add_argument('--tolerance-us', type=int, required=True)
    sealing = commands.add_parser('freeze')
    sealing.add_argument('--cap', type=int, required=True)
    sealing.add_argument('--evaluation-id', required=True)
    args = parser.parse_args()
    {'register': register, 'index': index, 'extract': extract, 'join': join, 'freeze': freeze}[args.command](args)


if __name__ == '__main__':
    main()
