# CT 日志条目：承诺叶与附加证书链的证据层边界分析

> 分析对象：`github.com/google/certificate-transparency-go`（本工作区源码，分支 `task/580`）
> 核心结论：透明度日志条目里的**承诺叶（MerkleTreeLeaf / leaf_input）与附加证书链（extra_data）是两个独立的证据层**。叶哈希（日志的密码学承诺）只由叶自身的 TLS 编码字节决定，与附加链没有任何字节级耦合。因此附加链损坏并不推翻"该承诺曾被纳入日志"这一事实；但也不能反过来把损坏链中的证书提升为可信证书——**可计算出叶承诺，只证明承诺字节存在且被 STH 覆盖，不等于恢复了一条可信的证书签发链**。

---

## 0. 两个证据层在字节结构上的分离

RFC 6962 §4.6 的 `get-entries` 响应中，每个条目由两个互不嵌套的字段组成（`types.go:567-572`）：

```go
type LeafEntry struct {
    LeafInput []byte `json:"leaf_input"`  // TLS 编码的 MerkleTreeLeaf —— 承诺层
    ExtraData []byte `json:"extra_data"`  // (未签名的) 额外数据，通常是证书链 —— 附加层
}
```

服务端写入时同样把二者分别存放（`trillian/util/log_leaf.go:105-110`）：

```go
return &trillian.LogLeaf{
    LeafValue:        leafData,    // = tls.Marshal(merkleLeaf)
    ExtraData:        extraData,   // = ExtraDataForChain(...) 或 ExtraDataForChainHash(...)
    LeafIndex:        leafIndex,
    LeafIdentityHash: leafIDHash[:],
}, nil
```

`extra_data` 的注释本身就标明它是 **"(unsigned) extra data"**（`types.go:571`），即它不参与日志签名，也不进入 Merkle 树。

### 0.1 承诺叶的内容（按条目类型）

叶结构 `MerkleTreeLeaf → TimestampedEntry`（`types.go:377-392`）：

| 条目类型 | 叶内承载的承诺字节 | 关键字段 |
|---|---|---|
| `X509LogEntryType(0)` | 完整叶证书的 DER（`ASN1Cert.Data`） | `TimestampedEntry.X509Entry` |
| `PrecertLogEntryType(1)` | `PreCert{IssuerKeyHash[32], TBSCertificate}` | `PrecertEntry`，其中 TBS 是**移除 poison 扩展后的 TBSCertificate DER**，不含预证书签名 |

### 0.2 附加链的内容（按条目类型）

`extra_data` 的 TLS 结构在 `RawLogEntryFromLeaf` 中按类型解码（`serialization.go:231-256`）：

- X.509 条目：`CertificateChain{Entries []ASN1Cert}`（`types.go:247-249`）——只含叶证书**之后**的签发链（issuer 起，到 root 止）。叶证书本身在叶内，**不在** extra_data 中。
- 预证书条目：`PrecertChainEntry{PreCertificate ASN1Cert, CertificateChain []ASN1Cert}`（`types.go:240-243`）——含**提交时的原始预证书 DER**（带 poison 扩展与预证书签名，见 `Precertificate.Submitted`，`types.go:395-405`）外加签发链。

### 0.3 叶哈希完全不触及附加链

承诺的计算路径（`serialization.go:199-208`）：

```go
func LeafHashForLeaf(leaf *MerkleTreeLeaf) ([sha256.Size]byte, error) {
    leafData, err := tls.Marshal(*leaf)
    ...
    data := append([]byte{TreeLeafPrefix}, leafData...) // RFC6962 §2.1 的 0x00 域分离前缀
    leafHash := sha256.Sum256(data)
    return leafHash, nil
}
```

输入只有 `0x00 || tls.Marshal(MerkleTreeLeaf)`。`ExtraData` 不出现在任何哈希输入中。包含性证明校验（`ctutil/loginfo.go:158-174`）也是先用 `LeafHashForLeaf` 算出叶哈希，再用 `proof.VerifyInclusion` 对照 STH 根哈希校验 audit path——整条验证链不需要 `extra_data` 的任何字节。

CTFE 服务端还有一个更激进的独立存储后端可佐证这种解耦：`indirectIssuanceChainService` 把签发链存入外部 KV 存储，`ExtraData` 里只放 `CertificateChainHash{IssuanceChainHash}` / `PrecertChainEntryHash{...}`（`trillian/util/log_leaf.go:62-80`、`types.go:254-264`）。叶值与链哈希分开持久化，链可以去重、也可以独立丢失。

---

## 1. 实际解码、证书解析与叶摘要代码路径

### 1.1 两阶段解码模型

客户端把 `LeafEntry` 转成可用对象分两步（`serialization.go:303-309`）：

```
LeafEntry ──RawLogEntryFromLeaf──▶ RawLogEntry（TLS 层解析，原始 DER 字节）
                                   │
                                   └──ToLogEntry──▶ LogEntry（ASN.1 层解析，x509.Certificate）
```

**第一阶段 `RawLogEntryFromLeaf`（`serialization.go:223-259`）——纯 TLS 层：**

1. `tls.Unmarshal(entry.LeafInput, &ret.Leaf)`，且要求 `len(rest)==0`，否则报 `MerkleTreeLeaf: trailing data`；
2. 按 `EntryType` 解码 `entry.ExtraData`：
   - X.509：解码失败 → `failed to unmarshal CertificateChain`；有残余 → `CertificateChain: trailing data`；
   - 预证书：解码失败 → `failed to unmarshal PrecertChainEntry`；有残余 → `PrecertChainEntry: trailing data`；
3. X.509 的 `ret.Cert` 直接取自**叶内**的 `X509Entry`；预证书的 `ret.Cert` 取自 **extra_data 中的 `PreCertificate`**，`ret.Chain` 取附加链。

注意：此阶段任何一步失败都**整体返回 `nil, error`**——即便此时 `ret.Leaf` 已经完整解码、叶哈希已经可以独立计算。这是当前源码中承诺层被附加层"连坐"的关键点（见 §4 建议 A）。

**第二阶段 `RawLogEntry.ToLogEntry`（`serialization.go:266-295`）——ASN.1 层：**

- X.509：`rle.Leaf.X509Certificate()` → `x509.ParseCertificate(叶内 X509Entry.Data)`（`types.go:409-414`）；
- 预证书：`rle.Leaf.Precertificate()` → `x509.ParseTBSCertificate(叶内 PrecertEntry.TBSCertificate)`（`types.go:422-427`），并组装 `Precertificate{Submitted: rle.Cert, IssuerKeyHash: 叶内32字节, TBSCertificate: 解析结果}`；
- **`rle.Chain` 原样透传，链上的证书在此阶段完全不被解析**（`serialization.go:268`）。链证书的解析发生在更上层的业务代码里（如 `scanner/matcher.go:224-233`、`ctutil/sctscan/sctscan.go:139`）。

### 1.2 x509 解析的致命/非致命错误分级

本仓库 fork 的 x509 包刻意做了宽松解析（`x509/x509.go:11-47`）：

- `ParseCertificate`（`x509/x509.go:2140-2167`）与 `ParseTBSCertificate`（`x509/x509.go:2106-2135`）在遇到违反 SHOULD 类条款等问题时，把错误收进 `NonFatalErrors`，**同时返回部分解析出的 `*Certificate`**；
- 只有 ASN.1 结构性损坏（严格与 lax 两种 `asn1.Unmarshal` 都失败、trailing data 等）才返回普通 error，即致命错误；
- 分级判定在 `x509.IsFatal`（`x509/x509.go:1507-1518`）：`NonFatalErrors` 与不含 fatal 项的 `*Errors` 为非致命，其余为致命。

`ToLogEntry` 只在 `IsFatal(err)==true` 时返回 nil；非致命错误随**仍然有效的 `*LogEntry`** 一起返回（`serialization.go:273-294` 的注释明确："may return a valid LogEntry object and a non-nil error value"）。

### 1.3 承诺计算与包含性验证路径（不依赖链）

- 叶哈希：`LeafHashForLeaf`（`serialization.go:199`），输入仅叶字节；
- 从链重建叶（用于 SCT/嵌入 SCT 校验，是**另一条方向**的路径）：`MerkleTreeLeafFromChain`（`serialization.go:110-161`）、`MerkleTreeLeafForEmbeddedSCT`（`serialization.go:167-196`）；这两个函数需要解析链上前 2–3 个证书来计算 `IssuerKeyHash = SHA256(issuer.RawSubjectPublicKeyInfo)`（`serialization.go:157`），因此**重建路径依赖链，而审计已存在条目不依赖链**；
- 包含性验证：`LogInfo.VerifyInclusionAt`（`ctutil/loginfo.go:158-174`），只用叶哈希 + audit path + STH 根；
- CLI 侧 `ctclient get-inclusion-proof --leaf_hash=...` 仅凭 32 字节哈希即可工作（`client/ctclient/cmd/get_inclusion_proof.go:76-81,122-125`），完全不需要链。

### 1.4 服务端的容错与连坐（两个相反方向的实例）

- **容错先例**：CTFE 的 `marshalGetEntriesResponse`（`trillian/ctfe/handlers.go:1247-1273`）即使 `tls.Unmarshal(leaf.LeafValue)` 失败，也只记日志、仍把原始字节返回给客户端，注释明确写道："We still return the data if it fails to deserialize as otherwise the root hash could not be verified"；`ExtraData` 为空也只记日志。这说明服务端设计上承认**原始承诺字节的可审计性优先于解析成功**。
- **连坐现状**：使用间接链存储时，`FixLogLeaf` 若按 `IssuanceChainHash` 在外部存储找不到链（`getByHash` 失败，`trillian/ctfe/services.go:171-193`），会直接返回错误，`rpcGetLeavesByRange`/`rpcGetEntryAndProof` 随之返回 HTTP 500（`trillian/ctfe/handlers.go:912-916, 1010-1012`）——此时**完好的叶也无法通过该端点取回**。

---

## 2. 分层诊断：什么条件下承诺字节仍可靠，哪些身份/链关系已不可恢复

诊断应自底向上分四层进行，每层独立给结论，避免把下层的损坏误判为上层承诺失效。

### 第 1 层：TLS 叶结构层（`leaf_input` 能否解码为 MerkleTreeLeaf）

**复核方法**：对 `LeafEntry.LeafInput` 执行 `tls.Unmarshal` 并检查 trailing data；对照 `serialization_test.go:380-456` 中已固化的错误字串（`failed to unmarshal MerkleTreeLeaf`、`MerkleTreeLeaf: trailing data`）。

| 情形 | 承诺字节是否可靠 | 诊断依据 |
|---|---|---|
| 叶 TLS 解码成功、无 trailing data | **可靠**。`ret.Leaf` 完整，`tls.Marshal(ret.Leaf)` 可重放出规范编码，`LeafHashForLeaf` 可计算 | `serialization.go:225-229` |
| 叶 TLS 解码失败 / 有 trailing data | 承诺**无法在本条目内重建**；但只要服务端仍持有同样的原始 `LeafValue` 字节且该字节曾被纳入树，审计方可向日志请求包含性证明（按索引），由 STH 侧证明该原始字节的存在——解析失败不等于承诺不存在 | 服务端容错先例 `handlers.go:1251-1260` |

### 第 2 层：Merkle 承诺层（叶哈希与包含性证明）

**复核方法**：`h, err := ct.LeafHashForLeaf(&rle.Leaf)`；再以 `h` 调 `get-proof-by-hash` 并用 `proof.VerifyInclusion` 对照可信 STH 根（`ctutil/loginfo.go:160-172`）。

- 只要第 1 层通过，**无论 extra_data 是否损坏、链证书能否解析，本层都能独立完成**。哈希输入不含任何链字节（`serialization.go:200-207`）。
- 本层成功的语义是严格且有限的：**日志在某 STH 的树中承诺了这一组确切的叶字节**。它不承诺链的完整性、不承诺叶证书当前有效、也不承诺任何 CA 签名关系。

### 第 3 层：叶内证书 ASN.1 层（承诺字节内的身份能否读出）

**复核方法**：调用 `ToLogEntry` 并用 `x509.IsFatal(err)` 分级；非致命错误要保留 `NonFatalErrors` 清单（含 ErrorID、字段、规范引用，见 `x509/error.go:11-20`）。

#### 2.1 X.509 条目仍能取得可靠承诺字节的条件

1. 第 1 层通过（叶 TLS 结构完好）；且
2. 叶内 `X509Entry.Data` 可由 `x509.ParseCertificate` 处理——**致命错误与非致命错误要分开看**：
   - 非致命（`IsFatal==false`）：身份字段（Subject、SAN、序列号、有效期、SPKI 等）仍可从返回的 `*Certificate` 读出，条目不丢；扫描器就是这样继续处理的（`scanner/scanner.go:95-106`，计入 `entriesWithNonFatalErrors` 后继续）；
   - 致命：承诺字节（DER 原文与叶哈希）**仍然可靠且可审计**，但结构化身份无法恢复。测试用例 `corruptedLeafDER` 固化了这一行为：期望错误 `failed to parse certificate`（`serialization_test.go:391-397`）。
3. **与 extra_data 完全无关**：X.509 的证书 DER 在叶内，附加链损坏只影响链，不影响叶证书承诺本身。

#### 2.2 预证书条目仍能取得可靠承诺字节的条件

1. 第 1 层通过；且
2. 叶内 `PrecertEntry.TBSCertificate` 可由 `ParseTBSCertificate` 处理（同样区分致命/非致命）；
3. **额外保障**：即使 extra_data 整体损坏，叶内仍独立持有两项承诺数据：
   - 去 poison 后的 TBSCertificate DER（身份主体、SAN、序列号、有效期、SPKI 等）；
   - 32 字节 `IssuerKeyHash = SHA256(issuer SPKI)`（`types.go:132-135`），可用于与候选 issuer 的 SPKI 哈希做**点对点比对**，但无法据其还原 issuer 证书本身。

预证书的致命损坏测试同样已固化（`corruptedPrecertTBS` → `failed to parse precertificate`，`serialization_test.go:433-440`）。

### 第 4 层：附加链与签发关系层（extra_data）

**复核方法**：先 TLS 解码 extra_data（区分 §1.1 的四种错误字串），再逐个 `x509.ParseCertificate(chain[i].Data)`，最后以 `Certificate.Verify`（`x509/verify.go:743`）对可信根池做路径验证。

#### 已无法恢复的身份与链关系（应在诊断输出中明确标记为"不可恢复"，而非静默通过）

| 损坏位置 | X.509 条目损失 | 预证书条目损失 |
|---|---|---|
| extra_data TLS 层损坏/截断 | `RawLogEntryFromLeaf` 整体报错（当前行为，`serialization.go:234-238`）；叶→root 的全部中间证书与 root 不可得；无法做 `Certificate.Verify` 路径构建 | 同左，**且 `Precertificate.Submitted`（带签名与 poison 的原始预证书 DER）丢失**；叶内 TBS 与 IssuerKeyHash 仍在 |
| 链中某张中间证书 DER 致命损坏 | 该中间证书身份不可读；经过它的签发路径断开；其余未损坏证书仍可单独解析 | 同左 |
| 链完整但签名/基本约束/有效期校验失败 | 密码学签发关系不成立，不能称为可信链（`scanner/matcher.go:204-273` 的 `CertVerifyFailMatcher` 即按此判定） | 同左；预证书还要处理 poison 扩展与 CT EKU 前置签发者（`matcher.go:242-263`） |
| 间接链存储中 `IssuanceChainHash` 对应记录丢失 | 服务端 `FixLogLeaf` 失败、端点 500（`handlers.go:912-916`）；若客户端从其他镜像取得 leaf_input，承诺仍可独立验证 | 同左，且 Submitted 预证书同样无法重建 |
| 仅 extra_data 缺失而叶完好 | 承诺与叶证书身份**无损**；损失仅限签发链 | 承诺与叶内 TBS/IssuerKeyHash **无损**；损失 Submitted 预证书与签发链 |

#### 两类条目都成立的边界判据

- **承诺层问题**（叶 TLS/ASN.1 损坏）：影响"日志承诺了什么内容"的可读性，但叶哈希与包含性证明仍可在原始字节层面成立；
- **附加层问题**（extra_data/链损坏）：只影响"由谁签发、能否链到可信根"，**逻辑上不可能使叶哈希变化**——因为哈希函数的输入里没有这些字节。

---

## 3. 兼容方案：保留原始承诺，不把损坏链升级为可信证书

原则：**证据降级、不证据伪造**。任何修复都不得用外部取来的证书替换或冒充日志已承诺的字节；修复结果必须带显式可信级别标记。以下严格区分"源码已实现行为"与"方案建议"。

### 3.1 源码已经实现的行为（可直接依赖）

| # | 行为 | 代码位置 |
|---|---|---|
| H1 | 叶哈希只依赖叶字节，链损坏不影响承诺计算 | `serialization.go:199-208` |
| H2 | 包含性证明验证只需要叶哈希 + audit path + STH 根 | `ctutil/loginfo.go:158-174`；CLI `get_inclusion_proof.go:76-81` |
| H3 | x509 解析区分致命/非致命；非致命错误下返回部分解析对象，扫描器计数后继续而不丢条目 | `x509/x509.go:1507-1518, 2140-2167`；`scanner/scanner.go:95-106` |
| H4 | `ToLogEntry` 不解析附加链，链的解析被推迟到业务层，链字节以 `[]ASN1Cert` 原样保留 | `serialization.go:266-295` |
| H5 | 服务端对损坏叶/缺失 ExtraData 采取"记日志但返回原始字节"的容错策略，保证根哈希仍可被客户端验证 | `trillian/ctfe/handlers.go:1251-1269` |
| H6 | migrillian 迁移时即使 x509 致命解析失败也原样迁移 `LeafValue`/`ExtraData`，仅记日志（"migrate this log entry as is"） | `trillian/migrillian/core/trillian.go:144-166` |
| H7 | `GetRawEntries` 只做 JSON 解析、不做证书解析，文档建议逐条目单独调 `LogEntryFromLeaf` 以隔离单条失败 | `client/getentries.go:48-68` |
| H8 | `ctclient get-entries` 对单条 `RawLogEntryFromLeaf` 失败只打印并 `continue`，不中断整批 | `client/ctclient/cmd/get_entries.go:68-76` |
| H9 | fixchain 的链修复只把 AIA 取来的候选证书放入中间证书池，再由 `cert.Verify` 对可信根做真实路径验证；拿不到验证通过的路径就返回 `FixFailed`，**不存在"取到即信任"** | `fixchain/fix.go:50-73, 170-210, 241-250` |

H9 是"不升级损坏链"的现成范式：外部补充的证书必须通过密码学路径验证后才进入结果链，且成功链与修复错误分别返回。

### 3.2 方案建议（源码当前未实现，标注为建议）

**建议 A：解耦 `RawLogEntryFromLeaf` 的叶解码与 extra_data 解码（保留承诺优先）。**

当前 extra_data 解码失败会让整个函数返回 nil（`serialization.go:234-238, 244-248, 252-256`），使调用方拿不到已完好的 `Leaf`。建议（向后兼容的新增 API，不改变既有函数签名与错误语义）：

- 新增 `RawLogEntryFromLeafTolerant`（或在 `RawLogEntry` 上增加 `ExtraDataDecodeErr error` 字段）：叶 TLS 解码成功即返回带 `Leaf` 的结果；extra_data 失败时把错误挂在该字段上，`Chain` 留空/保留已解码前缀；
- 调用方按 H1/H2 先完成叶哈希与包含性验证，再决定是否处理链；
- 对预证书条目，extra_data 失败时 `Submitted` 显式置空并标注，叶内 TBS 与 `IssuerKeyHash` 仍正常提供。
- 兼容性：旧函数保持原状；`serialization_test.go` 现有错误字串断言不受影响，新行为另加测试。

**建议 B：定义条目级可信级别枚举，贯穿诊断输出。** 例如：

- `L0_COMMITMENT_ONLY`：叶可解码、包含性证明通过，但无可用链（或 extra_data 损坏）；
- `L1_LEAF_IDENTITY_READABLE`：叶证书/TBS 解析成功（含带非致命错误清单的情形），链未验证；
- `L2_CHAIN_PRESENT_UNVERIFIED`：链证书均可解析，但未对可信根验证通过；
- `L3_TRUSTED_CHAIN`：`Certificate.Verify` 对可信根池验证通过。

任何消费方不得把 L0–L2 当作 L3 使用。`NonFatalErrors`/`x509.Errors` 的明细（`x509/error.go`、`x509/errors.go`）应原样附在级别旁，保证可复核。

**建议 C：损坏链的修复采用"候选池 + 强制密码学验证"，沿用 H9 范式而非替换原字节。**

- 原始 `extra_data` 字节与原始链 DER 必须原样留存（H4/H6 的做法），修复产生的链另存为独立字段，标记来源（AIA 抓取、外部缓存、其他日志镜像等）；
- 候选证书只有在 `Verify` 对可信根成功后才能进入"已验证链"；预证书场景按 `matcher.go:242-263` 处理 poison 与 CT EKU；
- 对预证书，可用叶内 `IssuerKeyHash` 与候选 issuer 的 `SHA256(RawSubjectPublicKeyInfo)` 比对作为**准入门槛**（哈希不符直接拒绝），但通过门槛只说明键匹配，仍需完整路径验证；
- 修复失败时条目降级为 L0/L1，保留承诺，不伪造 L3。

**建议 D：间接链存储后端的服务端容错。** 当前 `FixLogLeaf` 找不到链即 500（`handlers.go:912-916`），建议参照 H5 的容错哲学：链查找失败时仍返回 `LeafInput`，`extra_data` 返回叶内可得部分（预证书的 hash 结构或空链）并附带可机读的缺失标记，让客户端至少能完成承诺层审计；同时保留监控告警。此为服务端行为变更，需配套 API 兼容性评估。

**建议 E：诊断流水线顺序固定化。** 按本文 §2 的四层顺序实现：① TLS 叶解码 → ② 叶哈希 + 包含性证明 → ③ 叶内 ASN.1（致命/非致命分级）→ ④ extra_data TLS 解码 + 逐证解析 + 路径验证。任一层失败只阻断该层及以上的结论，不回退下层已经成立的结论。现有 `CertParseFailMatcher`（`scanner/matcher.go:161-175`）与 `CertVerifyFailMatcher`（同文件 177-273）已经分别覆盖第 ③、④ 层的失败检测，可作为该流水线的现成构件。

### 3.3 必须避免的反模式

1. **链损坏即丢弃整条目**：浪费仍然完好的承诺字节，也使 STH 覆盖范围内出现无法审计的空洞；
2. **用外部抓到的证书直接回填并标记为可信**：跳过 `Verify` 等于把损坏链"升级"为可信链，违背 H9 的既有安全范式；
3. **把叶哈希可计算当作链已恢复**：叶哈希成立只证明承诺存在（L0），与证书是否由可信 CA 签发（L3）是两件事；
4. **忽略非致命错误清单**：非致命只意味着结构可继续解析，错误本身（弱算法、违反 SHOULD 条款等）必须随条目保留可查。

---

## 4. 一页速查

| 问题 | 答案 | 代码依据 |
|---|---|---|
| 附加链损坏会改变叶哈希吗？ | 不会。哈希输入只有 `0x00 ‖ TLS(MerkleTreeLeaf)` | `serialization.go:199-208` |
| X.509 条目在链损坏时承诺还在吗？ | 在。叶证书 DER 在叶内，与 extra_data 无关 | `types.go:380`、`serialization.go:239` |
| 预证书条目在 extra_data 损坏时还剩什么？ | 叶内去 poison 的 TBS DER + 32 字节 IssuerKeyHash；丢失 Submitted 预证书与签发链 | `types.go:132-135, 395-405`；`serialization.go:249-250` |
| 当前代码在 extra_data TLS 解码失败时会怎样？ | `RawLogEntryFromLeaf` 整体返回 nil（连坐），需调用方自行先保叶——建议 A 针对此点 | `serialization.go:234-256` |
| 叶证书解析出错条目就废了吗？ | 非致命错误不废，返回部分对象 + 错误清单；致命错误下承诺字节仍可审计，仅结构化身份不可恢复 | `x509/x509.go:1507-1518, 2140-2167`；`scanner/scanner.go:95-106` |
| 包含性证明需要链吗？ | 不需要，叶哈希 + audit path + STH 根即可 | `ctutil/loginfo.go:158-174` |
| 能把修复来的链当可信链吗？ | 不能直接信任；必须经可信根路径验证（fixchain 已是此范式） | `fixchain/fix.go:75-88, 170-210` |
| 服务端有无"原始字节优先"先例？ | 有：叶反序列化失败仍返回原始字节以便验证根哈希 | `trillian/ctfe/handlers.go:1251-1260` |
