# IPv4-mapped IPv6 地址与允许网段成员关系分析

> 结论基于本仓库 netaddr 1.3.0 的实际代码路径，文中所有行为均经脚本实测验证。
> 涉及的核心实现：
> - `IPListMixin.__contains__`（`netaddr/ip/__init__.py:853`）——成员判断，**版本不同直接返回 False**
> - `BaseIP.is_ipv4_mapped`（`netaddr/ip/__init__.py:196`）——仅当 v6 地址高 32 位为 `0xFFFF`
> - `IPAddress.to_canonical`（`netaddr/ip/__init__.py:682`）——把 mapped 地址转回原生 IPv4，其余原样返回
> - 特殊地址常量（`netaddr/ip/__init__.py:1991` 起）与各 `is_*` 分类方法

## 1. 背景与三类地址

双栈（IPv4/IPv6）监听套接字 `AF_INET6` 开启 `IPV6_V6ONLY=0` 时，内核把 IPv4 客户端的源地址以 **IPv4-mapped IPv6** 形式交给应用：`::ffff:a.b.c.d`（RFC 4291 §2.5.5.2）。于是同一个物理客户端，在应用层可能以两种字面值出现。

| 类别 | 字面值示例 | `version` | 整数语义 |
|---|---|---|---|
| 原生 IPv4 | `192.168.1.10`、`127.0.0.1` | 4 | 32 位 |
| IPv4-mapped IPv6 | `::ffff:192.168.1.10`（等价写法 `::ffff:c0a8:10a`、`0:0:0:0:0:ffff:c0a8:10a`） | 6 | 高 96 位 = `0:0:0:0:0:ffff`，低 32 位承载 IPv4 |
| 普通 IPv6 | `2001:db8::5`、`::1`、`fd00::1`、`fe80::1` | 6 | 与 IPv4 无对应关系 |

注意区分已废弃的 **IPv4-compatible** 形式 `::192.168.1.10`（前缀全零、无 `ffff`）：`is_ipv4_mapped()` 对它返回 **False**，`to_canonical()` 不会转换它，本文的规范化流程对它不生效（见 §7）。

netaddr 官方文档对各分类方法的统一说明（`docs/source/conf.py:270`）是：

> There is no special handling of IPv4-mapped IPv6 addresses (`::ffff:0:0/96`, RFC 4291). If you need to treat them as if they were their IPv4 counterparts take a look at the `to_canonical` method.

即：**默认不做任何穿透处理，mapped 地址被当作普通 IPv6 对待**。

## 2. 成员关系的判定机制

`IPNetwork.__contains__` / `IPRange.__contains__` 的第一步就是协议族比对（`netaddr/ip/__init__.py:860-862`）：

```python
if isinstance(other, BaseIP):
    if self._module.version != other._module.version:
        return False
```

因此：

- 原生 IPv4 地址**只可能**命中 IPv4 CIDR，对任何 IPv6 网段（含 mapped 前缀）恒为 False；
- mapped IPv6 是 version 6 对象，**只可能**命中 IPv6 网段；它低 32 位的 IPv4 数值不会被拿去和 IPv4 CIDR 比较——即使写成 `::ffff:192.168.1.10`，对 `192.168.1.0/24` 的判断也是 **False**；
- 普通 IPv6 同理只命中 IPv6 网段；
- 字符串直接参与判断时（`'::ffff:192.168.1.10' in net`）会先隐式构造成 `IPAddress`，规则完全相同；
- `IPSet` 内部按协议族分桶存放，跨族成员判断同样为 False；
- 相等性也带族标记：`IPAddress('192.168.1.10') == IPAddress('::ffff:192.168.1.10')` 为 **False**，`key()` 分别是 `(4, ...)` 和 `(6, ...)`，两者哈希不同、去重时占两个槽位。

## 3. 规范化前：三类地址分别落入哪些网段

实测矩阵（✅=命中，❌=不命中）：

| 客户端地址 | 族 | `10.0.0.0/8` | `127.0.0.0/8` | `192.168.1.0/24` | `203.0.113.0/24` | `::ffff:0:0/96` | `::1/128` | `fc00::/7` | `2001:db8::/32` |
|---|---|---|---|---|---|---|---|---|---|
| `192.168.1.10` | v4 | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| `127.0.0.1` | v4 | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| `203.0.113.7` | v4 | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ |
| `::ffff:192.168.1.10` | v6 | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ |
| `::ffff:127.0.0.1` | v6 | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ |
| `::ffff:203.0.113.7` | v6 | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ |
| `::1` | v6 | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ |
| `fd00::1` | v6 | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ |
| `2001:db8::5` | v6 | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| `2606:4700:4700::1111` | v6 | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

要点：

1. **整个 `::ffff:0:0/96`（2³² 个地址）对所有 IPv4 CIDR 一律不可见。** 离线防火墙里占多数的 IPv4 CIDR 规则，在规范化前对 mapped 形式到达的 IPv4 客户端完全不生效。
2. mapped 地址唯一天然命中的是安全组另写的那几条 mapped IPv6 前缀。其中 `::ffff:0:0/96` 是**整个 IPv4 空间的映射**，放通它等价于放通全部 IPv4 客户端；`::ffff:192.168.1.0/120` 才精确对应 `192.168.1.0/24`（前缀长度 = 96 + 24 = 120）。
3. 普通 IPv6 与 mapped 空间互不相交，只受普通 IPv6 前缀约束。

## 4. `to_canonical()` 规范化后的成员关系

`to_canonical()` 的实现（`netaddr/ip/__init__.py:700-702`）：非 mapped 地址**原样返回同一对象**；mapped 地址调用 `ipv4()` 减去 `0xFFFF00000000`，返回一个新的原生 IPv4 对象。

| 输入 | 规范化结果 | 族是否变化 |
|---|---|---|
| `192.168.1.10` | `192.168.1.10` | 否（同一对象） |
| `::ffff:192.168.1.10` | `192.168.1.10` | **v6 → v4** |
| `::ffff:127.0.0.1` | `127.0.0.1` | **v6 → v4** |
| `::ffff:203.0.113.7` | `203.0.113.7` | **v6 → v4** |
| `::1`、`fd00::1`、`2001:db8::5` | 原样 | 否（保持 v6） |
| `::192.168.1.10`（compatible） | 原样 | 否（保持 v6） |

规范化后重跑同一张成员表，关键变化只有 mapped 三行：它们现在与对应原生 IPv4 地址的判定**逐格一致**——`::ffff:192.168.1.10` 规范化后命中 `192.168.1.0/24`，不再命中 `::ffff:0:0/96`；普通 IPv6 各行完全不变。

规范化把“同一客户端的两种字面值”收敛到同一个 v4 对象，于是匹配语义与“纯 IPv4 世界”完全等价。

## 5. 回环、私有、全局可达等分类判断的变化

netaddr 1.x 没有单一的 `is_private()`，私有判断按族拆成 `is_ipv4_private_use()`（RFC 1918，仅对 v4 有效，`__init__.py:758`）和 `is_ipv6_unique_local()`（`fc00::/7`，仅对 v6 有效，`__init__.py:769`）。所有 `is_*` 方法都**先按 `self._module.version` 选表**，因此 mapped 地址走的是 IPv6 表，不会“看穿”到内嵌 IPv4。

### 5.1 实测对照表（mapped 地址，规范化前 vs 规范化后）

| 地址 / 方法 | `is_loopback` | `is_ipv4_private_use` | `is_link_local` | `is_multicast` | `is_reserved` | `is_global` | `is_ipv4_mapped` |
|---|---|---|---|---|---|---|---|
| `::ffff:127.0.0.1` 前 | **False** | False | False | False | True | False | **True** |
| → `127.0.0.1` 后 | **True** | False | False | False | True | False | False |
| `::ffff:10.0.0.1` 前 | False | **False** | False | False | True | False | True |
| → `10.0.0.1` 后 | False | **True** | False | False | False | False | False |
| `::ffff:192.168.1.10` 前 | False | **False** | False | False | True | False | True |
| → `192.168.1.10` 后 | False | **True** | False | False | False | False | False |
| `::ffff:169.254.1.1` 前 | False | False | **False** | False | True | False | True |
| → `169.254.1.1` 后 | False | False | **True** | False | False | False | False |
| `::ffff:224.0.0.1` 前 | False | False | False | **False** | True | False | True |
| → `224.0.0.1` 后 | False | False | False | **True** | False | True | False |
| `::ffff:8.8.8.8` 前 | False | False | False | False | True | **False** | True |
| → `8.8.8.8` 后 | False | False | False | False | False | **True** | False |
| `::ffff:203.0.113.7` 前 | False | False | False | False | True | False | True |
| → `203.0.113.7` 后 | False | False | False | False | True | False | False |

普通 IPv6 地址因 `to_canonical()` 原样返回，所有分类结果不变（如 `::1` 始终 `is_loopback()=True`、`fd00::1` 始终 `is_ipv6_unique_local()=True`、`fe80::1` 始终 `is_link_local()=True`）。

### 5.2 逐条解释

- **回环 `is_loopback()`**：v4 查 `127.0.0.0/8`，v6 只查 `::1/128` 这一个 /128。mapped 回环 `::ffff:127.0.0.1` 不等于 `::1`，规范化前判 **False**；规范化后变 `127.0.0.1`，判 **True**。这是最需要警惕的翻转：任何“拒绝回环来源”的策略在规范化前对 mapped 回环形同虚设。
- **私有地址**：`is_ipv4_private_use()` 开头就要求 `version == 4`，所以 mapped 地址恒为 **False**，规范化后对 `10/8`、`172.16/12`、`192.168/16` 内嵌地址变为 **True**。IPv6 侧 `is_ipv6_unique_local()` 不受影响——mapped 空间不在 `fc00::/7`，普通 ULA 规范化前后都是 True。
- **全局可达 `is_global()`**：v6 的不可达清单（`IPV6_NOT_GLOBALLY_REACHABLE`，`__init__.py:2072`）显式包含 `::ffff:0:0/96`，因此**任何 mapped 地址规范化前 `is_global()` 恒为 False**，哪怕内嵌的是公网 IPv4。规范化后改查 IPv4 清单，`::ffff:8.8.8.8` → `8.8.8.8` 即翻为 **True**，而 `::ffff:10.0.0.1` → `10.0.0.1` 两侧都是 False。若现有日志/审计用 `is_global()` 区分内外网来源，不规范化会把所有双栈 IPv4 客户端一律记成“非全局”。
- **保留 `is_reserved()`**：mapped 空间落在 v6 保留段 `::/8` 内（`IPV6_RESERVED`，`__init__.py:2053`），所以 mapped 地址规范化前**恒为 True**；规范化后按内嵌 IPv4 的实际归属判断（`10.0.0.1` 翻为 False，`127.0.0.1`、TEST-NET 等仍为 True）。
- **链路本地 / 组播**：同理，mapped 形式在 v6 表里既不是 `fe80::/10` 也不是 `ff00::/8`，两个判断恒 False；规范化后 `169.254/16`、`224.0.0.0/4` 的内嵌地址分别翻为 True。
- **`is_ipv4_mapped()` 自身**：规范化后对象已是 v4，该值从 True 变 False——如果审计流水需要保留“原始来源是 mapped 形式”这一事实，应在规范化之前记录。
- **`is_unicast()`**：定义为“非组播”，三类地址规范化前后均为 True（组播内嵌地址除外），无实际翻转风险。

## 6. 对允许名单的安全影响：会不会绕过限制或被误挡？

### 6.1 规范化本身不产生绕过

`to_canonical()` 的转换集合是闭合的：只有高 32 位恰为 `0xFFFF` 的 v6 地址（即 `::ffff:0:0/96`）会变成 v4，其余 v6 地址原样返回，而 v4 地址与 v6 网段的成员判断恒 False。实测 `2001:db8::1`、`fe80::1`、`::1`、`fd00::1`、乃至废弃的 `::192.168.1.10`，规范化后都不可能命中任何 IPv4 CIDR。**普通 IPv6 客户端无法借规范化“钻进” IPv4 允许规则**，不存在提权路径。

### 6.2 不规范化时的主要风险是“误挡”，且可能伴随放通过宽

- **误挡（false deny）**：双栈监听到的 IPv4 客户端以 mapped 形式到达，而规则大多是 IPv4 CIDR，跨族判断恒 False → 本应放通的内网/白名单客户端被挡在外面。
- **为补救而写的 mapped 前缀容易过宽**：若直接放通 `::ffff:0:0/96` 来消除误挡，等于一次性放通全部 2³² 个 IPv4 地址，IPv4 CIDR 上的精细限制被整体架空——这才是真正的“越过限制”路径，但它来自规则写法，而非规范化。正确的等价写法是逐条翻译前缀（`192.168.1.0/24` → `::ffff:192.168.1.0/120`）。
- **分类策略同步失效**：规范化前 mapped 回环不是 loopback、mapped 私网不是 private、mapped 公网不是 global，基于这些 `is_*` 方法的旁路拦截或打标全部失真（见 §5）。

### 6.3 规范化时必须让规则侧做同样处理，否则制造“死规则”和新的误挡

只把客户端地址 `to_canonical()`，而保留 `::ffff:…` 形式的规则，会让这些规则永远匹配不上（实测：规范化后的 `192.168.1.10` 对 `::ffff:192.168.1.0/120` 为 False）。混合名单（同时含 v4 CIDR 和 mapped 前缀）在单边规范化后表现为一半条目失效。两种自洽的部署方式：

1. **入口统一规范化（推荐）**：客户端地址在进入匹配逻辑前统一 `to_canonical()`；加载规则时对每条 `IPNetwork` 做同样转换（mapped 前缀转回对应 IPv4 CIDR，普通 v6 前缀保留）。此后全部匹配在单一表示上进行，语义等价于纯 IPv4/纯 IPv6 双表，无重复、无死规则。
2. **双表示并行**：对每个 IPv4 客户端同时用 v4 和 `ipv6()` mapped 两种形式查两套表。维护成本高，且要保证两套表条目严格对应，容易漂移，不建议。

### 6.4 决策速查

| 场景 | 不规范化 | 仅客户端规范化、规则不动 | 客户端与规则统一规范化 |
|---|---|---|---|
| mapped 形式的白名单 IPv4 客户端 | 被 v4 CIDR 误挡；仅命中 mapped 前缀 | 命中 v4 CIDR ✅ | 命中 v4 CIDR ✅ |
| 普通 IPv6 客户端 | 仅受 v6 前缀约束 | 同左，无变化 | 同左，无变化 |
| `::ffff:0:0/96` 这类宽前缀规则 | 放通全部 IPv4（过宽风险） | 变成死规则，相关客户端被误挡 | 转回等价 v4 前缀后按原意匹配 |
| mapped 回环/私网的分类拦截 | 拦截失效（loopback/private 均 False） | 恢复生效 | 恢复生效 |
| 普通 IPv6 借 mapped 绕过 v4 规则 | 不可能 | 不可能 | 不可能（实测验证） |

## 7. 附带注意事项

- **IPv4-compatible 地址（`::a.b.c.d`，无 `ffff`）不被规范化**：`is_ipv4_mapped()` 为 False，`to_canonical()` 原样返回，它永远命中不了 IPv4 CIDR。该形式已被 RFC 4291 废弃，正常协议栈不会产生，但做异常输入审计时应单独识别（可用 `is_ipv4_compat()`）。另外底层 `ipv4()` 方法对低 32 位数值的 v6 地址（如 `::1`）也会做数值转换，这与 `to_canonical()` 的严格 mapped 判定不同——规范化请只用 `to_canonical()`，不要直接用 `ipv4()`。
- **字面格式不影响结论**：`::ffff:192.168.1.10`、`::ffff:c0a8:10a`、全写形式、大小写 `FFFF` 解析后都是同一对象。
- **去重与日志关联**：mapped 与原生 v4 的 `key()`/哈希不同，若用地址做字典键或日志聚合，规范化前同一客户端会产生两个身份；建议先规范化再入键，同时另存原始字面值。
- **`IPSet` 同样按族分桶**，跨族包含判断为 False，上述结论对 `IPSet`、`IPNetwork`、`IPRange` 三类容器一致适用。

## 附：验证环境

- netaddr 1.3.0（本仓库工作区源码），Python 隔离模式（`python -I`）运行。
- 验证覆盖：三类地址对 8 条代表性 v4/v6 网段的成员判断、规范化前后全部 9 个 `is_*` 分类方法、字符串隐式解析、`IPSet`/`IPRange` 跨族包含、相等性与哈希、compatible 地址边界。
