# 威胁情报智能爬虫 Agent — 设计与架构文档

> 本文档完整描述 `/home/shi/agent_my/agent_core/` 的架构设计与工作流。
> 最后更新: 2026-05-13

---

## 一、整体架构

```
┌─────────────────────────────────────────────────────────────────┐
│                      用户输入 (自然语言)                          │
└───────────────────────────┬─────────────────────────────────────┘
                            │
┌───────────────────────────▼─────────────────────────────────────┐
│  Agent 层 (agent.py)                                            │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │  LangGraph ReAct 循环                                     │   │
│  │  1. LLM (DeepSeek) 推理 → 决定用哪个工具                    │   │
│  │  2. 执行工具 → 得到结果                                    │   │
│  │  3. 再推理 → 继续或结束                                    │   │
│  └─────────────────────────────────────────────────────────┘    │
│  工具: 8个注册工具                                              │
└───────────────────────────┬─────────────────────────────────────┘
                            │
        ┌───────────────────┼───────────────────┐
        ▼                   ▼                   ▼
┌───────────────┐   ┌───────────────┐   ┌───────────────┐
│ 新闻/文章爬取   │   │ 威胁情报爬取    │   │  RAG检索       │
│ (crawl4ai MCP) │   │ (v3精确引擎)   │   │ (deepsearcher) │
└───────┬───────┘   └───────┬───────┘   └───────┬───────┘
        │                   │                   │
        ▼                   ▼                   ▼
  Playwright渲染      requests直接请求      Milvus向量库
  Markdown输出        精确XPath提取        文档检索
  通用IOC提取         按字段入库(0NULL)
```

---

## 二、文件清单

### 核心框架（6个文件，共 1,881 行）

| 文件 | 行数 | 职责 |
|------|:----:|------|
| `agent.py` | 327 | LangGraph Agent 主循环 + DeepSeek API 客户端 |
| `config.py` | 53 | 配置管理（API Key、模型参数、系统提示词） |
| `tools.py` | 133 | 工具注册中心（自动导入所有工具） |
| `rag_tool.py` | 105 | RAG 检索 + Web 搜索工具 |
| `mcp_server.py` | 102 | MCP Server（将Agent暴露为MCP协议） |
| `crawl4ai_mcp.py` | 194 | crawl4ai MCP 客户端（Playwright渲染） |

### 威胁情报模块（5个文件，共 1,142 行）

| 文件 | 行数 | 职责 |
|------|:----:|------|
| `threat_classifier.py` | 375 | URL自动分类器（18种威胁类型） |
| `threat_extractor_v2.py` | 596 | 站点特定XPath提取器（单页/列表页提取） |
| `threat_storage.py` | 478 | 存储路由（MySQL自动建表+字段匹配 / TXT文件） |
| `threat_crawler_v3.py` | 715 | **精确两级爬取引擎**（17个爬虫器，v3核心） |
| `threat_tools.py` | 104 | 工具注册（threat_crawl / threat_search等） |

### 总计：11 个 Python 文件，约 3,023 行代码

---

## 三、8个Agent工具详解

### 新闻/文章类（crawl4ai）

| 工具名 | 用途 | 底层技术 | 输出 |
|--------|------|---------|------|
| **web_crawl** | 爬取网页Markdown内容 | crawl4ai + Playwright | Markdown文本 |
| **web_crawl_json** | 爬取+结构化IOC提取 | crawl4ai + IOC正则 | JSON（含title/host/ioc） |
| **web_search_crawl** | Google搜索+爬取 | crawl4ai + Google | 搜索结果Markdown |

### 威胁情报类（v3精确引擎）

| 工具名 | 用途 | 底层技术 | 输出 |
|--------|------|---------|------|
| **threat_crawl** | 爬取情报URL并入库 | requests + 站点XPath | 入库报告 |
| **threat_search** | 搜索情报并自动入库 | 同上 | 入库报告 |
| **threat_list_categories** | 查看所有分类 | — | 分类列表 |

### 通用类

| 工具名 | 用途 | 底层技术 | 输出 |
|--------|------|---------|------|
| **rag_search** | 本地知识库检索 | deepsearcher (Milvus) | 检索结果 |
| **web_search** | 互联网搜索 | crawl4ai | 搜索结果 |

---

## 四、v3精确爬取引擎详解

### 4.1 什么是"两级爬取"？

```
传统方案（其他爬虫/我之前的v1/v2）:
  爬列表页 → 直接提取列表的摘要字段 → 入库（大量NULL）
  
v3引擎:
  爬列表页 → 提取详情页URL → 爬详情页 → 从key-value表格提取全部字段 → 入库（0 NULL）
```

### 4.2 6种采集模式

| 模式 | 工作原理 | 代表爬虫 | 数据库表 |
|------|---------|---------|---------|
| **① key-value详情页** | 列表页→详情页→`<th>`+`<td>`键值对提取 | SSLBL, FeodoTracker, CXSecurity | origin_ssl_database, origin_feodotracker_* |
| **② 固定列序表格** | 按ID递增→固定位置`<td>`→列索引提取 | ExploitDB, VXVault, BadIP | origin_exploitdb, cntd_vx_iplist |
| **③ 单页表格** | 直接爬表格页面→行遍历→列索引 | Nusenu, DanTor, Hax | data_nusenu, tor_list_new, data_hax |
| **④ JSON API** | HTTP GET→JSON解析→字段映射 | InQuest, CriminIP, XForce | aggregate_reputation_db, origin_crimin |
| **⑤ ID增量爬取** | MAX(ID)+1开始→逐ID递增→404跳过 | ExploitDB, VXVault | origin_exploitdb, cntd_vx_iplist |
| **⑥ 纯文本下载** | GET→文本解析→IP/域名提取→TXT保存 | Spamhaus, DNS.PL | TXT文件 |

### 4.3 17个已实现的爬虫

| # | 爬虫 | 站点 | 所属分类 | 目标表 |
|---|------|------|---------|-------|
| 1 | SSLBLSpider | sslbl.abuse.ch | 恶意SSL | origin_ssl_database + malware |
| 2 | FeodoSpider | feodotracker.abuse.ch | C2/僵尸网络 | origin_feodotracker_* (3表) |
| 3 | AA419Spider | db.aa419.org | 钓鱼链接 | origin_dbaa419_new |
| 4 | CXSecuritySpider | cxsecurity.com | 漏洞/攻击代码 | origin_cxsecurity_new |
| 5 | ExploitDBSpider | exploit-db.com | 漏洞/攻击代码 | origin_exploitdb |
| 6 | VXVaultSpider | vxvault.net | 恶意样本 | cntd_vx_iplist |
| 7 | BadIPSpider | badip.com | 恶意IP | origin_badip |
| 8 | NusenuSpider | nusenu.github.io | 暗网/Tor | data_nusenu |
| 9 | DanTorSpider | dan.me.uk | 暗网/Tor | tor_list_new |
| 10 | HaxSpider | hax.or.id | 攻击代码 | data_hax |
| 11 | PhishtankSpider | phishtank.com | 钓鱼链接 | origin_phish_tank_new |
| 12 | ProxyListSpider | proxy-list.download | 代理IP | origin_proxy_list |
| 13 | InquestSpider | labs.inquest.net | IOC聚合 | aggregate_reputation_db |
| 14 | CriminIPSpider | criminalip.io | 垃圾邮件 | origin_crimin |
| 15 | XForceSpider | xforce.ibmcloud.com | 垃圾邮件/扫描 | xforce_ip / xforce_ip_type |
| 16 | DomainTxtSpider | dns.pl | 域名列表 | TXT文件 |
| 17 | SpamhausSpider | spamhaus.org | IP黑名单 | TXT文件 |

### 4.4 11种防NULL机制

| # | 机制 | 代码实现 | 来源借鉴 |
|---|------|---------|---------|
| 1 | **详情页提取全部字段** | 列表页只取URL → 所有值去详情页取 | 全部原始脚本 |
| 2 | **`''.join([])` 空字符串** | `safe_join()` → xpath无匹配时返回`''`而非None | 全部 |
| 3 | **缺失字段显式填充** | `fill_missing(dic, key_list)` → 不在字典的填`''` | dbaa419原始脚本 |
| 4 | **全if-else分支覆盖** | 每个字段if-elif-else，最后else赋值`''` | sslbl原始脚本 |
| 5 | **三元表达式全覆盖** | `"yes" if 有元素 else "no"` 两个分支都赋值 | hax原始脚本 |
| 6 | **safe_text防None** | `cell.xpath(...) or ''` | 全部 |
| 7 | **硬编码INSERT列名** | SQL中列名写死，%s数量=列数 | 全部原始脚本 |
| 8 | **DESCRIBE动态过滤** | 只插入表中存在的列，不存在的忽略 | mysql_db.py |
| 9 | **INSERT IGNORE** | 重复数据自动跳过 | 通用 |
| 10 | **404/空记录跳过** | 特殊标记返回，不插入NULL行 | exploit-db原始脚本 |
| 11 | **conn.ping(True)重连** | 数据库断线自动重连 | sslbl原始脚本 |

### 4.5 防NULL代码示例（以SSLBL为例）

```python
# 从详情页提取key-value对
dic = {}
for r in tree.xpath("//table[contains(@class,'table-bordered')]//tr"):
    k = safe_join(r.xpath("./th/text()"))   # → '' 而非 None
    v = safe_join(r.xpath("./td/text()"))    # → '' 而非 None
    if k: dic[k] = v

# 构造record，每个字段都有兜底
record = {
    "SHA1": dic.get("SHA1 Fingerprint:", ''),    # get()默认''
    "CN": dic.get("Certificate Common Name (CN):", ''),
    "TLS_Version": dic.get("TLS Version:", ''),
    # ...共11个字段，每个都有 ''
}

# 最终兜底
fill_missing(record, ALL_FIELDS)  # 确保0 NULL
```

---

## 五、数据流一览

```
用户: "爬这个 https://sslbl.abuse.ch/ssl-certificates/"
  ↓
Agent调用 threat_crawl(url)
  ↓
threat_crawler_v3.py → ThreatCrawlerAgent.crawl_url()
  ↓
匹配到 SSLBLSpider → crawl(limit=3)
  ↓
第1级: 爬列表页 → 提取3个详情页URL
  ↓
第2级: 爬详情页 → <th>字段名</th><td>值</td> → 11个字段
  ↓
fill_missing() 兜底 → 确保0 NULL
  ↓
insert_records("origin_ssl_database", records)
  ↓
数据库: 3条新记录，全部字段非空
  ↓
返回报告给用户
```

---

## 六、数据库存储

### MySQL 连接信息

```
主机: 45.129.8.133
端口: 3306
用户: cntd-mysql
数据库: cntd
表: origin_* / data_* / cntd_* / tor_* / xforce_* / abuseipdb_* 等70+张表
```

### TXT 文件存储

```
本地: /tmp/threat_data/*/
服务器: /home/spider/txt_spider/*/data/ (需SSH)
      /home/journalism_spider/update_ioc/*/data/
```

---

## 七、部署与验证

```bash
# 验证8个工具全部注册
cd /home/shi/agent_my
.venv/bin/python3 -c "from agent_core.tools import registry; [print(t.name) for t in registry.list_tools()]"

# 测试单个爬虫
.venv/bin/python3 agent_core/threat_crawler_v3.py SSLBL

# 测试全部爬虫
.venv/bin/python3 agent_core/threat_crawler_v3.py
```
