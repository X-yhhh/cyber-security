# P6 冻结离线评价工具

该目录只做冻结评价与运行时对拍。不会训练、选择阈值、变更 P4 后端/数据库、生成可执行防火墙命令或开启自动能力。依赖见 `requirements.txt`，实际版本写入准入登记；Mac 与 Windows 的 ONNX Runtime 可不同，但必须通过同一权重和全量输入对拍。

## 入口与产物

1. `python3 -B -m unittest discover -s scripts/p6 -p 'test_*.py'`：全部使用合成数据，不打开真实 test。
2. `evaluate.py prepare`：核验候选包、类别/策略/预处理/切分/指标哈希，L1 在完整 validation 上做框架自检；登记评价代码、运行时、观察来源清单和访问日志哈希。此步骤不打开封存 test 或原始观察内容。
3. `evaluate.py run`：从受控入口读 L1 test，在同一评价中核对原始观察的时间/端口旁路，按连接首次过阈值判定，输出模型/规则/OR 并用指标、G1/G2、类别离线资格、质量覆盖/排除和框架对拍。
4. `runtime.py`：在另一平台重放本次已冻结的纯数值张量，输出全量概率与对拍报告；张量包不含标签、标识符、地址或时间。
5. `closeout.py`：直接复算保存的双端输出并绑定 L1/L3 报告，生成独立收口记录。原始登记、候选 manifest 和策略不回写。

以下是 L1 的调用形态，路径由实际冻结 run 提供，产物目录必须不存在且位于忽略的 `.cache` 或 `artifacts` 中：

```sh
python3 -B scripts/p6/evaluate.py prepare \
  --candidate .cache/p3-round-2/candidate \
  --frozen .cache/p3-a-20261007/frozen \
  --extract .cache/p3-a-20261007/extract \
  --output .cache/p6-round-2/l1 \
  --layer L1 --evaluation-id NEW_REGISTERED_ID \
  --change-description '已登记的候选与评价口径变化' \
  --change-reason '已登记的根因与修正依据'
python3 -B scripts/p6/evaluate.py run \
  --registration .cache/p6-round-2/l1/registration.json
```

示例是 T4 调用形态，不是运行授权；`NEW_REGISTERED_ID` 须取新计划登记值，真实读取须先获授权。本次 T1 没有运行该流程。准备新包见 [T1 使用说明](../../docs/模型训练与评估记录.md#93-t1-工具使用说明)。若依赖安装在本次受控目录，调用时通过 `PYTHONPATH` 引用，不能修改全局 Python 或已有环境。Windows L3 使用其已冻结的 `sealed-test/dataset.jsonl`，只报告受控慢速攻击与困难良性；不宣称全新独立 holdout。L2 的 P3 A7 仍未完成时显式记为未准备，不生成占位成绩。

L2（CSE-CIC-IDS2018，V2-1.1）使用 `scripts/p3/prepare_multiclass_l2.py` 封存的 `L2_test_only` 组合：`prepare --layer L2 --evaluation-id <封存清单中的唯一 ID>`，只允许读取一次，访问日志中出现过任何读取即拒绝登记；结果只报告，门槛记为 report_only。受害主机没有可确认的正常入站流量，L2 不报告误报率。

## 冻结与读取边界

- 新候选同时校验现行 rc.3 manifest 和 rc.4 decision-policy，核对制品、类别、特征选列、只告警状态及计划绑定。评价版本从计划读取，指标定义须绑定现行验收文档；新来源口径不能复用历史 `2026-10-07.1`。
- 历史 candidate-v2 保留 rc.2 manifest 和研究格式策略，只允许 `evaluate.py check --candidate .cache/p3c-20261007/candidate-v2 --legacy-candidate-v2` 只读检查。该模式绑定原包校验清单及 `efcbd12` Schema 的固定 SHA，不开放 prepare/run，也不改写旧成绩或资格。
- 新计划不含 `decisionPolicySha256`：策略引用准备包计划的 SHA，候选校验清单及 P6 登记再绑定策略 SHA，避免循环哈希。登记同时锁定现行两个 Schema、模型、计划、策略和评价代码，run 在打开 test 前复核。
- `modelOnly`、`ruleOnlyById.<ruleId>` 各自保存连接级指标；`classEligibility.<family>.modelOnly` 和 `ruleOnly.<ruleId>` 各自对照召回 ≥80% / 精确 ≥90%，不用 OR 成绩代替任何来源。`sourceEligibility.<family>.model/rules` 提供同一资格的策略合成接口；closeout 独立复算两者并拒绝篡改。聚合 `ruleOnly` 仅为报告对比项。
- 事件时间、服务端口和标签为评价旁路。原始观察必须逐字段等于冻结模型输入；旁路缺失、文件变动、重复 ID 或同 parent 标签/来源冲突均失败，不按文件顺序猜测时间，不重新生成测试特征。
- L1 从第一次打开（包括哈希核验）即记 `access_started`，失败也消耗一次。最多三次、不能重用 ID；第 2/3 次必须在准入前登记改动与原因，入口持久化后才开放文件。登记后代码、依赖或访问状态改变则拒绝运行。
- 原始 test 读取后恢复目录和文件权限 `000`。解析失败时 runner 排空子进程输出，让入口完成重封存；并发或崩溃残留锁拒绝继续读取，须先核对状态。Windows 只读属性不是对同账户强制隔离。
- 跨平台重放复用本次登记的数值张量，不重新读取原始 test、不重新计算阈值、不新增拟合。报告绑定同一评价 ID 和模型哈希；不能用它另做选型或阈值搜索。
- 所有类别保持 `alert_only`、`candidateOnly=true`。离线资格仍须 G3、平台能力和真实资产授权；高 L1 成绩不消除质量排除、网站视角偏差或跨数据集泛化局限。

本轮 L1 使用读取前登记的 v1 代码，原字节保存在受控 run 的 `code-v1/` 与 Windows 传输包中。Windows 合成回归随后发现零耗时导致吞吐率除零；v2 只改用高分辨率计时并将零耗时吞吐率记为 null，分类/统计/阈值与访问规则不变。修复回归后再登记 L3 的 v2 代码哈希；没有重读 L1，收口证据分别绑定两次登记。

参见 [开发路线](../../docs/模型训练与评估记录.md#10-p6-第-2-次-l1-评价-p6-l1-022026-10-10a12) 与 [验证与验收](../../docs/验证与验收.md)。
