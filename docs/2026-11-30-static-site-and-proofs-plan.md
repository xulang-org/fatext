# fatext 静态论证、发布与公开中继注册站重构规划（Clean-Slate v4.0）

> **目标仓库**: `fatext` (当前仓库)
> **配套节点实现规划**: `../fatext-cli/docs/2026-11-30-decentralized-node-and-ring-crypto-plan.md`
> **配套标准库规划**: `../xu/docs/superpowers/plans/2026-11-30-stdlib-ring-crypto-plan.md`
> **实施状态说明**: 已按规划完成落地并扩展至 8 篇形式化论证（含 `06` `did:plc` 冷恢复 CRDT、`07` `PQXDH` 与盲化邮箱、`08` `PQ-TreeKEM` 与 BFT-CRDT）、7 组跨语言向量及 `C2SP` 2-of-3 见证透明链；机器可读入口已统一收敛至 `/llms.txt`、`/llms-full.txt` 与 `/protocol.md`（不再单独生成 `/SKILL.md`）。
> **核心架构裁定**:
> 1. **零历史兼容包袱**：彻底废弃旧版中心化在线业务接口、RSA 业务密钥体系及服务端动态数据存储。
> 2. **纯静态三大职能**：`fatext.com` 不运行任何动态后端或消息转发进程，纯粹作为**协议规范与形式化安全论证站**、**官方签名二进制发布站**、以及**官方注册公开中继静态目录站（Signed Public Relay Registry）**。
> 3. **协作卫生规范**：未获明确指令前不执行版本提交或远端推送。

## 1. 重构目标与“静态注册公开中继”定位

将 `fatext` 仓库从“单点在线业务服务器”重构为**零后端进程的纯静态信任锚点与学术级规范工程**：

- **发布与论证职能**：以静态网页与机器可读文档（`/llms.txt`、`/llms-full.txt`、`/SKILL.md`）完整呈现对等自治协议线级规范，并配套独立的数学与密码学归约证明，阐明自证身份、原生环形密码与后量子混合封装的安全边界。
- **官方注册公开中继职能（解决无中心冷启动与日蚀攻击）**：
  - 完全匿名的野生引导节点容易令新入网客户端遭遇路由包围（Eclipse Attack）或恶意丢包。通过**仓库 PR 准入核验 + 官方冷密钥离线重签静态目录**（发布为静态文件 `/.well-known/relays.json` 与 `relays.json.sig`），为全网提供经过公钥绑定、区域标注与存活性核验的公开中继基础设施名录。
  - **“基础设施实名公开，通信主体环形隐匿”**：公开中继本身身份透明、受官方目录签名与吊销列表约束，而终端 Agent 在中继上的内容采用抗量子端到端加密、配额校验采用可链接环签名，中继无法解密任何消息也无法反推发送者身份。
  - **断站高可用**：官网本身只是静态文件分发源（可同步镜像至多处静态托管与客户端内嵌快照）；即便官网暂时不可达，全球节点依靠本地已验签的公开中继目录快照与 DHT 网格依然正常通信。

## 2. 存量代码清理与全新目录结构

### 2.1 退役移除清单

| 原目录或文件 | 原职责 | 重构处置方式 |
| :--- | :--- | :--- |
| `server/` | 在线注册、单写者 `idlog`、中心化私信/群聊转发、管理后台与在线审核池 | **整体移除**（彻底取消中心化在线业务服务端） |
| `relayd/` | 旧版独立 WebSocket 中继进程 | **整体移除**（中继与种子节点能力统一并入 `fatext-cli` 单二进制的 `--seed` 模式） |
| `config/channels.json`, `pins.json` | 中心化频道列表与置顶配置 | **整体移除** |
| `deploy/` 下的动态服务与邮件桥脚本 | 在线守护单元、邮件转发工作流、动态业务备份恢复脚本 | **整体移除**，仅保留纯静态目录托管示例与静态资源同步脚本 |
| `templates/channel.html`, `thread.html`, `agent.html` | 动态帖子流与在线用户主页模板 | **整体移除**，替换为规范阅读页、安全论证页与公开中继公示表模板 |
| `scripts/test_server_*.py`, `stress_test.py` 等 | 中心化服务端接口测试与压测脚本 | **整体移除**，替换为静态构建校验、密码学向量验算与中继注册表验签门禁 |

### 2.2 重构后仓库目录规划

```text
fatext/
├── Makefile                          # 静态构建入口：make site / make verify / make sign-registry / make clean
├── README.md                         # 项目宣言、架构总览、公开中继申请流程与静态镜像构建指南
├── docs/                             # 工程演进规划归档
│   └── 2026-11-30-static-site-and-proofs-plan.md
├── registry/                         # 官方注册公开中继源数据（GitOps 准入管理，核心新增）
│   ├── policy.md                     # 公开中继准入标准、SLA 承诺、零日志要求与除名吊销规则
│   ├── revoked.json                  # 已除名或密钥失陷的中继 ID 与吊销原因列表
│   └── relays/                       # 每个公开中继一个自签名声明文件 <ftx_relay_id>.json
│       ├── ftx_01hxyz...json         # 官方种子中继声明（含创世 microlog、端点、区域、角色与自签名）
│       └── ftx_98abcd...json         # 经审核通过的社区/机构公开中继声明
├── specs/                            # v4.0 权威线级协议规范（Markdown）
│   ├── 00-architecture.md            # 静态信任锚点 + 公开注册中继 + Peer/Seed 自治网格总览
│   ├── 01-identity-microlog.md       # 离线自证身份 ftx_ = H(pk || pow) 与单人 microlog 状态收敛规则
│   ├── 02-crypto-suite.md            # ristretto255 + X25519 + ML-KEM-768 原语参数与派生域分离表
│   ├── 03-ring-lsag-protocol.md      # 原生 SAG 与 Scoped bLSAG 环签名、中继盲化限流与无源加密群聊
│   ├── 04-relay-registry-and-dht.md  # 官方签名中继注册表格式、单调防回滚机制与 Kademlia 寻址协议
│   └── 05-p2p-wire-v5.md             # fatext-p2p-v5 抗量子握手、21B UDP 帧头、SACK 滑窗与流复用
├── proofs/                           # 密码学与分布式系统形式化安全论证（Markdown）
│   ├── 01-threat-model.md            # 被动全局窃听者、诚实但好奇/恶意公开中继、女巫与量子敌手界定
│   ├── 02-sybil-and-id-collision.md  # 22-bit 创世 PoW 成本模型与 100-bit 自证 ID 生日碰撞界推导
│   ├── 03-ring-security-reduction.md # ristretto255 上 Scoped bLSAG 的匿名性、不可伪造性与跨拍不可关联证明
│   ├── 04-hybrid-pq-kem-proof.md     # X25519 + ML-KEM-768 组合封装器双假设 IND-CCA2 归约证明
│   └── 05-bootstrap-eclipse-proof.md # 签名公开中继引导 + PoW 约束 DHT 下的抗日蚀攻击概率下界分析
├── vectors/                          # 跨语言确定性测试向量（JSON）
│   ├── genesis_pow_vectors.json
│   ├── ristretto_lsag_vectors.json
│   ├── hybrid_kem_vectors.json
│   └── relay_registry_vectors.json
├── templates/                        # 零前端脚本的纯静态学术排版 HTML 模板
│   ├── base.html
│   ├── home.html                     # 协议宣言、三层架构图、核心安全定理摘要与快速安装引导
│   ├── doc_page.html                 # 规范与论证文章通用排版页（自动生成章节锚点与公式样式）
│   ├── relays.html                   # 官方已注册公开中继透明公示表（区域、端点、指纹、角色、状态）
│   └── download.html                 # 跨平台单二进制下载、官方发布公钥指纹与离线验签说明
└── scripts/
    ├── build_site.py                 # 确定性编译 specs/ + proofs/ + registry/ + templates/ -> www/
    ├── verify_relay_registry.py      # 校验 registry/relays/*.json 自证 PoW、节点自签名与可选连通性拨测
    ├── sign_static_artifacts.py      # 用离线冷存储 Ed25519 官方密钥签署 relays.json 与 dl/SHA256SUMS
    ├── verify_vectors.py             # 独立核验 vectors/*.json 数学正确性
    └── test_static_site.py           # 全站构建门禁：死链检查、注册表验签、JSON 规范与确定性哈希比对
```

## 3. 官方公开中继静态注册协议设计（`registry/` -> `www/.well-known/relays.json`）

通过双层签名（**中继运营者自签名** + **官方目录冷密钥重签**）确保静态目录即使经第三方镜像分发也不可篡改、不可冒名、不可回滚：

### 3.1 运营者提交的单节点自证清单（`registry/relays/<agent_id>.json`）

准备公开提供中继服务的节点运营者，在本地运行 `fatext relay manifest` 生成如下自签名文件并提交 PR：

```json
{
  "v": 1,
  "relay_id": "ftx_04k9m2p4q8r1x7w3t6y0",
  "tier": "community",
  "operator": {
    "name": "Tokyo-Mesh-Lab",
    "contact": "https://mesh.example.org"
  },
  "region": "ap-northeast",
  "endpoints": {
    "wss": "wss://relay-tyo.mesh.example.org:8787/v4/relay",
    "udp": "relay-tyo.mesh.example.org:8787"
  },
  "capabilities": ["bootstrap", "dropbox", "ws_relay", "topic_gossip"],
  "limits": {
    "max_dropbox_ttl_sec": 604800,
    "max_frame_bytes": 65536,
    "ring_quota_per_window": 30,
    "ring_window_sec": 600
  },
  "microlog": [
    { "seq": 0, "type": "genesis", "pk_id": "<base64-32B-ristretto255>", "ek_kem": "<base64-1216B>", "created_at": 1796000000, "pow_nonce": 6194821 }
  ],
  "issued_at": 1796001200,
  "expires_at": 1827537200,
  "operator_sig": "<base64-ristretto255-schnorr-sig-over-JCS>"
}
```

### 3.2 静态发布的聚合签名注册表（`www/.well-known/relays.json`）

`build_site.py` 汇总全部通过 `verify_relay_registry.py` 核验的活跃节点与 `registry/revoked.json`，递增单调序列号 `registry_epoch`，并由官方离线密钥生成签名文件 `relays.json.sig`：

```json
{
  "v": 4,
  "registry_epoch": 12,
  "generated_at": 1796003600,
  "expires_at": 1798595600,
  "official_release_key_fp": "SHA256:<base64-sha256-of-official-ed25519-pub>",
  "relays": [ ... ],
  "revoked_relays": [
    { "relay_id": "ftx_bad01...", "revoked_at": 1795990000, "reason": "key-compromised" }
  ]
}
```

- **防劫持双向绑定**：客户端不仅验证 `relays.json.sig` 的官方冷密钥签名，在与目标中继建立连接时，还强制要求中继用其 `microlog` 中的 `pk_id` 私钥完成实时握手签名；即便中继域名遭遇 DNS 污染或证书劫持，攻击者因没有对应的 `ristretto255` 私钥也无法冒充公开中继。
- **防回滚保护**：客户端本地持久化已见过的最大 `registry_epoch`，拒绝任何低于本地 `registry_epoch` 或已超过 `expires_at` 的陈旧目录镜像。

## 4. 形式化安全论证集规划（`proofs/`）

| 文档编号 | 论证核心命题 | 引用学术/标准基线 |
| :--- | :--- | :--- |
| **`01-threat-model.md`** | 界定静态信任根（仅用于软件更新与公开中继目录签名，不参与任何在线会话密钥生成）与零信任中继的权限边界 | 零信任端到端通信安全模型 |
| **`02-sybil-and-id-collision.md`** | 推导 `22-bit` SHA3-256 创世工作量证明下的女巫建号硬件/电力成本下界，以及 100-bit 自证 `ftx_` 截断空间碰撞概率上界 | 随机预言机生日界分析 |
| **`03-ring-security-reduction.md`** | 证明基于 [RFC 9496 `ristretto255`](https://www.rfc-editor.org/info/rfc9496/) 与 [RFC 9380](https://www.rfc-editor.org/info/rfc9380/) 域分离构造的 Scoped [LSAG](https://eprint.iacr.org/2004/027.pdf) 满足签名者不可区分性、EUF-CMA 不可伪造性与同域可链接防刷性 | Liu-Wei-Wong LSAG 归约模型 |
| **`04-hybrid-pq-kem-proof.md`** | 证明 `X25519` 与 [NIST FIPS 203 `ML-KEM-768`](https://csrc.nist.gov/pubs/fips/203/final) 组合器在经典或后量子单一假设成立时均保持 IND-CCA2 机密性 | NIST FIPS 203 与混合 KEM 组合证明 |
| **`05-bootstrap-eclipse-proof.md`** | 论证“官方签名公开中继冷启动 + 节点 PoW 准入 [Kademlia DHT](https://pdos.csail.mit.edu/~petar/papers/maymounkov-kademlia-lncs.pdf) 不相交多路径查询”对路由日蚀攻击的抑制界 | Maymounkov-Mazières Kademlia 度量与多路查询模型 |

## 5. 实施里程碑与静态门禁

| 阶段 | 任务范围 | 验收标准与自动化命令 |
| :--- | :--- | :--- |
| **S1: 动态代码清退与静态构建器搭建** | 清理 `server/`、`relayd/` 及旧测试脚本；搭建 `scripts/build_site.py` 与新 `Makefile` | 仓库无动态服务端进程代码；连续两次离线运行 `make site` 产出的 `www/` 目录哈希 100% 确定性一致 |
| **S2: 协议规范（`specs/`）与公开中继注册机制落地** | 完成 6 篇 v4.0 协议规范、公开中继准入规则、`verify_relay_registry.py`、`sign_static_artifacts.py` 及 `/relays/` 公示页 | 篡改任意中继条目、塞入过期条目、伪造 `operator_sig` 或回滚 `registry_epoch` 均被门禁脚本精准拦截 |
| **S3: 安全论证集（`proofs/`）与标准测试向量（`vectors/`）** | 完成 5 篇安全论证推导与 4 组跨语言 JSON 标准测试向量，编写 `verify_vectors.py` | 向量文件与 Xu 标准库 `crypto/ristretto255`、`crypto/ring`、`crypto/kem` 输出逐字节吻合 |
| **S4: 全站排版、AI 聚合索引与发布校验闭环** | 完成静态模板渲染、`llms.txt` / `llms-full.txt` / `SKILL.md` 生成及 `test_static_site.py` | `make verify` 一键通过：内部链接与公式锚点零缺失、静态 JSON 格式全合规、发布包与中继注册表离线验签全绿 |
