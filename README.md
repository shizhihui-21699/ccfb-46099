# 企业网盘租户安全基线合并与生效模块

平台给每个租户一份安全基线（外链必须带密码、禁止匿名上传……），租户管理员只能在基线之上**加严**，不能放宽。
本模块负责：

1. 用声明式 schema 表达基线规则及其收紧方向；
2. 把租户提交的策略安全地合并到基线之上，保证**任何一条基线限制都不会丢失或被放宽**；
3. 提供运行时生效（enforcement）API，所有检查失败关闭（fail-closed）。

无 Composer 依赖，PHP 8.1+，全部代码严格类型（`declare(strict_types=1)`）。

## 为什么不能用 PHP 原生数组合并

渗透测试发现的四类语义陷阱，本仓库的 `examples/naive-merge-pitfalls.php` 可直接复现：

| 原生写法 | 问题 | 安全后果 |
| --- | --- | --- |
| `array_merge()` | 数字键重新编号，列表按位置覆盖 | 租户的 `["public"]` 直接顶替基线白名单 |
| `$base + $tenant` | 同名键只保留左边 | 租户合法加严的值静默失效；左右反过来又变成租户覆盖基线 |
| `array_merge_recursive()` | 同名字符串键合并成数组，单值变数组 | `true` 与 `false` 变成 `[true,false]`，下游判断全部失真 |
| 松散比较 `==` / 弱类型 | `null`、`""`、`"0"` 被当作空或 false | 空值抹掉硬性要求，字符串零冒充布尔/整数 |

**本模块不调用任何 PHP 通用数组合并函数**，交集、并集全部手写且使用严格比较（`in_array(..., true)`）。

## 核心设计：基线 schema 驱动，而不是租户数据驱动

遍历路径完全由基线 schema 决定。租户文档只在"拒绝未知键"时才被单独遍历，因此数字键重编号、加号保留左边、递归单值变数组等问题在结构上不可能发生。

### 五种带方向的规则类型（`src/SecurityPolicy/Rule.php`）

| 类型 | 基线含义 | 允许的租户操作 | 拒绝的操作 |
| --- | --- | --- | --- |
| `bool`（`sense: restriction`） | `true` 是安全态，如外链必须带密码 | 保持 `true` | 改成 `false` |
| `bool`（`sense: permission`） | `false` 是安全态，如禁止匿名上传 | 保持 `false` | 改成 `true` |
| `int_min` | 下界 N（如密码最小长度 12） | 调大（≥N） | 调小（<N） |
| `int_max` | 上界 N（如外链有效期 30 天） | 调小（≤N，含 0） | 调大（>N） |
| `whitelist` | 取值全集 universe 的一个基线子集 | 只删不增；**空列表合法**（等于关闭功能） | 增加基线未启用的值、universe 之外的值、非字符串元素 |
| `require_set` | 必须始终保留的集合 | 只增不减，漏掉的基线项自动补回 | 非字符串元素 |

每条规则自带一个**单调合并子**：输出永远不比基线松。即使记录了违规，生效值也回退为基线值。

### 输入校验防线

- JSON 用 `JSON_THROW_ON_ERROR` 解码，不做任何隐式标量转换；字符串永远是字符串，由类型检查拒绝。
- 叶子收到 `null` / `""` → `EMPTY_VALUE`（注意 `"0"`、`0`、`false` 不算空，它们走各自的类型规则，`0` 是合法的 `int_max`）。
- 叶子收到对象/数组、对象位收到标量/列表 → `INVALID_TYPE`，整个基线子树原样保留。
- schema 中不存在的键（含 `__proto__`、`debug_bypass` 等注入键）→ `UNKNOWN_KEY`。
- 根节点是 JSON 数组、整数键 → `INVALID_TYPE`。
- `version` / `tenant_id` / `updated_at` 为保留元数据键，允许出现但永不进入生效树。

### 两条合并入口（`Merger` / `PolicyService`）

- `evaluate()`（严格）：出现任意违规即抛 `PolicyMergeException`，携带**全部**违规明细，整份租户提交被拒绝——用于配置写入。
- `dryRun()` / `computeSafely()`（审计/预览）：永不抛异常，返回"只含安全值"的生效策略 + 违规列表。该路径下基线限制同样不会丢失。

### 生效层（`Enforcer.php`）

- 每个业务动作一个强类型方法（外链、匿名上传、文件类型、密码合规、会话空闲、设备数）。
- 取值统一走 `EffectivePolicy::mustGet()`：规则缺失时抛 `MissingRuleException` 而不是放行。
- 返回 `Decision`（allow/deny + 原因），`mustAllow()` 可在拒绝时抛异常，保证拒绝原因可审计。

## 目录结构

```
baselines/platform-baseline.json     平台基线（声明式，含版本号）
src/SecurityPolicy/
  Rule.php                 五种规则类型与单调合并子（核心）
  Baseline.php             基线 schema 容器、默认生效树
  BaselineLoader.php       基线 JSON 加载与启动期校验
  Merger.php               schema 驱动的递归合并（无原生数组合并）
  EffectivePolicy.php      不可变生效策略 + 点路径查询 + sha256 指纹
  PolicyService.php        应用门面：evaluate / evaluateJson / dryRun
  Enforcer.php             运行时生效 API（fail-closed）
  Decision.php             allow/deny 判定对象
  Violation.php            结构化违规记录（9 种违规码）
  PolicyMergeException / PolicyDeniedException / MissingRuleException
bin/policy-check           CLI：基线文件 + 租户 JSON → 接受/拒绝
examples/                  合法与恶意租户样例、原生合并陷阱演示
tests/SecurityPolicyTest.php  92 个断言的测试套件
```

## 使用方式

### CLI

```bash
php bin/policy-check baselines/platform-baseline.json examples/tenant-legitimate.json tenant-good
# exit 0，打印生效策略与指纹

php bin/policy-check baselines/platform-baseline.json examples/tenant-attack.json tenant-evil
# exit 2，逐条打印 9 个违规（BOOL_LOOSENING / INT_TOO_LARGE / WHITELIST_ADDITION / ...）
```

### 代码

```php
$service = PolicyService::fromBaselineFile(__DIR__ . '/baselines/platform-baseline.json');

// 严格模式：违规即抛异常
try {
    $effective = $service->evaluate('tenant-001', $tenantPolicyArray);
} catch (PolicyMergeException $e) {
    foreach ($e->violations as $v) { /* 记录审计日志 */ }
}

// 审计/预览模式：永不抛异常，基线值始终兜底
[$effective, $violations] = $service->dryRun('tenant-001', $tenantPolicyArray);

// 运行时生效
$enforcer = new Enforcer($effective);
$enforcer->canCreateExternalLink(withPassword: true, expiryDays: 7, scope: 'team')
         ->mustAllow(); // 不满足则抛 PolicyDeniedException
```

### 新增一条规则

在 `baselines/platform-baseline.json` 的对应分组里加一个叶子即可，无需改合并代码：

```json
"max_share_members": { "type": "int_max", "baseline": 100 }
```

需要全新的收紧语义（如枚举区间、正则约束）时，在 `Rule.php` 增加一个类型并实现自己的 `apply*()` 合并子，
契约只有一条：**返回的生效值永远不弱于基线值，任何不信任输入都要产生 `Violation`**。

## 测试

```bash
php tests/SecurityPolicyTest.php      # 92 assertions, 0 failed
php examples/naive-merge-pitfalls.php # 原生合并陷阱 vs 本模块行为对照
```

测试覆盖：合法加严全链路、布尔双向语义、字符串零/空值/浮点/嵌套结构投毒、整数上下界、
白名单增项与 universe 外取值、必备集合补全、未知键/根列表/数字键攻击、JSON 解码路径、
生效层 fail-closed、指纹稳定性，以及恶意合并后基线对象不被污染。
