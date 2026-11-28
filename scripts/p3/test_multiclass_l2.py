"""L2 标签判定与时段换算回归；只用合成值，不读取任何 CSE2018 原件或封存数据。"""
import unittest

from prepare_multiclass_l2 import (ATTACKERS, MAPPING, OFFSET_US, SCHEDULE, WINDOW_MARGIN_US, capped,
                                   decide, windows)
from multiclass_common import micros


class L2LabelTest(unittest.TestCase):
    def test_six_tiers_fail_closed(self):
        attack = [{'rawLabel': 'DoS Hulk'}]
        self.assertEqual(decide(attack, '18.219.193.20', False)[0], 'dos_flood')
        self.assertEqual(decide(attack + [{'rawLabel': 'BENIGN'}], '18.219.193.20', False)[1], 'association_conflict')
        self.assertEqual(decide([{'rawLabel': 'FTP-BruteForce - Attempted'}], '172.31.70.4', False)[1], 'attempted')
        self.assertEqual(decide([{'rawLabel': 'DDoS-LOIC-UDP'}], '18.218.115.60', False)[1], 'excluded_attack_type')
        # 登记攻击机即使在 172.31.0.0/16 内、标为 BENIGN 也不能回退为 normal。
        self.assertEqual(decide([{'rawLabel': 'BENIGN'}], '172.31.70.16', False)[1], 'unmatched_attacker_source')
        self.assertEqual(decide([{'rawLabel': 'BENIGN'}], '172.31.64.10', True)[1], 'excluded_host_time_window')
        self.assertEqual(decide([{'rawLabel': 'BENIGN'}], '172.31.64.10', False), ('normal', None, 'publisher_documented'))
        # 互联网背景扫描标为 BENIGN 也只排除（阶段三诊断的教训）。
        self.assertEqual(decide([{'rawLabel': 'BENIGN'}], '77.72.1.1', False)[1], 'external_or_unassociated')
        self.assertEqual(decide([], '77.72.1.1', False)[1], 'external_or_unassociated')

    def test_publisher_windows_are_utc_with_margin(self):
        hoic = [w for w in windows('Wednesday-21-02-2018') if w['rawLabel'] == 'DDoS-HOIC'][0]
        self.assertEqual(hoic['startUs'], micros('2018-02-21T18:05:00+00:00') - WINDOW_MARGIN_US)
        self.assertEqual(hoic['endUs'], micros('2018-02-21T19:06:00+00:00') + WINDOW_MARGIN_US)
        self.assertFalse(hoic['excluded'])
        udp = [w for w in windows('Wednesday-21-02-2018') if w['rawLabel'] == 'DDoS-LOIC-UDP'][0]
        self.assertTrue(udp['excluded'])
        self.assertEqual(OFFSET_US, 4 * 3600 * 1000000)
        self.assertTrue({raw for raw, *_ in SCHEDULE if raw in MAPPING} <= set(MAPPING))
        self.assertIn('172.31.70.46', ATTACKERS)

    def test_activity_cap_is_deterministic_and_score_free(self):
        items = [{'activityId': 'a', 'physicalConnectionId': f'{i:04x}'} for i in range(10)]
        items += [{'activityId': 'b', 'physicalConnectionId': 'ffff'}]
        kept, dropped = capped(list(reversed(items)), 3)
        self.assertEqual([row['physicalConnectionId'] for row in kept], ['0000', '0001', '0002', 'ffff'])
        self.assertEqual(dict(dropped), {'a': 7})


if __name__ == '__main__':
    unittest.main()
