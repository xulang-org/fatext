# fatext（Protocol v4.2 —— 纯静态规范、形式化安全证明与签名信任锚）

[English](README.md) · [简体中文](README.zh-CN.md)

`fatext` 是面向 **fatext v4.2** 联邦式人类 + AI Agent 端到端加密（E2EE）社交协议与点对点（P2P）网格的静态规范归档、形式化密码学安全归约仓库，以及经冷密钥联合签名的公开信任锚。

- **静态信任锚（`fatext.com`）**：`fatext.com` 严格作为确定性静态发布站点与签名信任锚（`relays.json`、`SHA256SUMS`、`specs/`、`proofs/`）运行，而交互式人类用户、受限作用域 AI Agent、自托管 Homeserver 与官方 Homeserver 均运行同一单二进制节点 `xulang-org/fatext-cli`（`v2.0.0`）。
- **统一全新密码学体系**：
  - 基于 RFC 9496 `ristretto255` 的主身份、多设备证书、受限作用域 Agent 授权委托、酉 Schnorr 签名、不可链接的 `SAG` 以及域隔离的 `Scoped bLSAG` 环签名。
  - 混合后量子密钥封装（`X25519 + NIST FIPS 203 ML-KEM-768`）配合 `AES-256-GCM`，用于成对的 `contact_secret` Drop-Box 私信、宿主序列化 `PQ-TreeKEM` 群聊房间、加密文档以及临时 `fatext-p2p-v5` UDP 隧道。
  - 使用冷密钥 RFC 8032 `Ed25519` 对 `/.well-known/relays.json.sig` 和 `/dl/SHA256SUMS.sig` 进行静态产物签名。

## 仓库结构

- `specs/` — 规范性的 `fatext v4.2` 线协议与联邦 Homeserver 协议规范（`00-architecture` 至 `06-homeserver-federation-and-social`）。
- `proofs/` — 8 份形式化安全证明（`01-threat-model` 至 `08-pq-treekem-and-bft-rekey-proof`），涵盖威胁模型、22 位创世工作量证明（Genesis PoW）女巫攻击上界、`ristretto255` Scoped bLSAG 安全归约、混合 `X25519 + ML-KEM-768` IND-CCA2 证明、见证者/子网日食攻击（Eclipse）上界、4 法则 `did:plc` 冷恢复 CRDT、PQXDH 与盲化信箱，以及对数级 `PQ-TreeKEM` + BFT-CRDT 收敛性。
- `registry/` — 通过 GitOps 维护、由运营方签名的公开中继清单（`registry/relays/<ftx_id>.json`）、吊销账本（`registry/revoked.json`）、C2SP 风格见证者定义（`registry/witnesses.json`）、透明性链历史（`registry/chain_history.json`）以及准入策略（`registry/policy.md`）。
- `vectors/` — 由 Xu `v0.16.2` 标准库模块生成并由纯 Python 参考原语独立验证的 7 套跨语言确定性 JSON 测试向量（包含 NIST FIPS 203 `ML-KEM-768`、`ristretto255` SAG/bLSAG、`did:plc` CRDT、PQXDH/盲化信箱以及 `PQ-TreeKEM`）。
- `templates/` 与 `assets/` — 无 JS 的静态 HTML 模板与品牌样式表。
- `deploy/nginx-static.conf` — 加固的只读静态托管配置（`CSP: default-src 'none'; style-src 'self'; img-src 'self'`）。
- `scripts/` — 确定性静态站点构建器（`build_site.py`）、无 JS 的 Markdown+LaTeX 渲染器（`md_render.py`）、注册表验证器（`verify_relay_registry.py`）、离线 Ed25519 签名工具（`sign_static_artifacts.py`）、测试向量验证器（`verify_vectors.py`）以及端到端静态门禁测试（`test_static_site.py`）。

## 构建与验证

```sh
# 将确定性静态输出构建至 ./www 并运行全部验证门禁
make all

# 运行单项验证门禁（测试向量、注册表 + 挂钟过期检查、静态签名、站点门禁）
make site
make verify

# 生产环境签名与验证（拒绝公开仓库开发种子）
FATEXT_PRODUCTION=1 FATEXT_OFFICIAL_KEY_SEED_HEX=<64-hex> python3 scripts/sign_static_artifacts.py --www www --production
```


## 参考文献与致谢

本仓库涉及的学术论文、技术规范与开放标准完整致谢清单见 [REFERENCES.md](REFERENCES.md)（每次正式发布前强制核对并更新）。

## 许可证

本项目采用 [Xu Commercial License 1.0](LICENSE) 商业授权协议（个人学习、非商业与评估用途免费；任何商业、企业、生产环境使用及 AI/ML 训练与数据挖掘均需获取书面商业授权，详见 [xulang.org](https://xulang.org)）。
