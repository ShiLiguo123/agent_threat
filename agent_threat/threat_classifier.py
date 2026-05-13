"""
威胁情报URL自动分类器
=====================
根据URL关键词/域名/页面特征，自动判断威胁数据类型，
映射到正确的存储目标（MySQL表名 或 TXT文件路径）

映射规则基于巡检表知识库学习结果
"""

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


# ============ 分类规则 ============

@dataclass
class ThreatCategory:
    """威胁数据类型定义"""
    name: str                      # 分类名称
    keywords: List[str]            # URL/域名匹配关键词
    storage_type: str              # "mysql" | "txt" | "both"
    mysql_table: Optional[str]     # MySQL表名（mysql类型）
    txt_path: Optional[str]        # TXT文件存储路径（txt类型）
    description: str               # 说明
    key_fields: List[str]          # 需要提取的关键字段
    crawl_strategy: str = "auto"   # auto | static | js | proxied


# ============ MySQL 存储分类规则 ============

MYSQL_CATEGORIES = [
    ThreatCategory(
        name="钓鱼链接",
        keywords=["aa419", "phishtank", "phish", "openphish", "fakebank"],
        storage_type="mysql",
        mysql_table="origin_dbaa419_new",
        txt_path=None,
        description="钓鱼网站/欺诈链接",
        key_fields=["Url", "Domain", "SiteIP", "Scam_Type", "Date_Added", "Web_Host", "ASNumber", "Status", "Registrar"],
        crawl_strategy="proxied",
    ),
    ThreatCategory(
        name="恶意IP",
        keywords=["abuseipdb", "badip", "ip-sc", "hax.or.id", "spamhaus.org", "projecthoneypot", "danger.rulez"],
        storage_type="mysql",
        mysql_table="abuseipdb_new_ip",
        txt_path=None,
        description="恶意IP/攻击源IP",
        key_fields=["ip", "country", "first_capture_time", "last_capture_time", "number_attacks", "categories"],
        crawl_strategy="proxied",
    ),
    ThreatCategory(
        name="恶意SSL",
        keywords=["sslbl.abuse.ch", "ssl-certificates", "ja3"],
        storage_type="mysql",
        mysql_table="origin_ssl_malware",
        txt_path=None,
        description="恶意SSL证书/JA3指纹",
        key_fields=["SHA1", "CN", "TLS_Version", "First_time", "Last_time", "Status", "Malware_samples", "Botnet"],
        crawl_strategy="proxied",
    ),
    ThreatCategory(
        name="暗网/Tor",
        keywords=["tornode", "dan.me.uk/tornodes", "nusenu", "tor-stats", "torproject", "torstatus", "metrics.torproject"],
        storage_type="mysql",
        mysql_table="tor_list_new",
        txt_path=None,
        description="Tor节点/暗网数据",
        key_fields=["ip", "name", "flags", "country", "AS_number", "version", "first_seen"],
        crawl_strategy="static",
    ),
    ThreatCategory(
        name="垃圾邮件/恶意流量",
        keywords=["criminalip", "botscout", "xforce", "ibmcloud", "spam", "cleantalk"],
        storage_type="mysql",
        mysql_table="origin_crimin",
        txt_path=None,
        description="垃圾邮件源/恶意流量",
        key_fields=["ip_address", "inbound_score", "outbound_score", "country", "port", "abuse_record"],
        crawl_strategy="proxied",
    ),
    ThreatCategory(
        name="C2/僵尸网络",
        keywords=["feodotracker", "abuse.ch/browse", "botnet", "commandandcontrol"],
        storage_type="mysql",
        mysql_table="origin_feodotracker_botnet",
        txt_path=None,
        description="C2服务器/僵尸网络",
        key_fields=["IP_address", "Port", "Malware", "Status", "First_seen", "Last_online", "MD5", "File_Type"],
        crawl_strategy="proxied",
    ),
    ThreatCategory(
        name="漏洞/攻击代码",
        keywords=["cxsecurity", "exploit-db", "packetstorm", "cnnvd", "cnvd.org", "cve", "nvd.nist"],
        storage_type="mysql",
        mysql_table="origin_cxsecurity_new",
        txt_path=None,
        description="漏洞信息/攻击代码/Exploit",
        key_fields=["cve", "title", "type_t", "platform", "author", "published", "tags", "vulnerable_app"],
        crawl_strategy="static",
    ),
    ThreatCategory(
        name="恶意软件/样本",
        keywords=["vxvault", "adwareremoval", "nictasoft", "tracker.viriback", "loldrivers", "filescan", "maldun"],
        storage_type="mysql",
        mysql_table="data_malware",
        txt_path=None,
        description="恶意软件/样本信息",
        key_fields=["url", "md5", "signature", "ip_port", "time", "vt"],
        crawl_strategy="proxied",
    ),
    ThreatCategory(
        name="代理IP",
        keywords=["proxydocker", "proxy-list.download", "proxy.list"],
        storage_type="mysql",
        mysql_table="origin_proxy_list",
        txt_path=None,
        description="开放代理IP列表",
        key_fields=["ip", "port", "anon", "country", "iso", "ping", "data_type"],
        crawl_strategy="static",
    ),
    ThreatCategory(
        name="IOC聚合",
        keywords=["labs.inquest", "threatfox.abuse", "aggregate_reputation", "repdb"],
        storage_type="mysql",
        mysql_table="aggregate_reputation_db",
        txt_path=None,
        description="多源聚合IOC数据",
        key_fields=["data", "data_type", "derived", "derived_type", "source", "source_url"],
        crawl_strategy="static",
    ),
    ThreatCategory(
        name="备案信息",
        keywords=["beian88", "beianx", "beian"],
        storage_type="mysql",
        mysql_table="beian_db",
        txt_path=None,
        description="网站备案信息",
        key_fields=["domain", "icp", "owner", "time"],
        crawl_strategy="static",
    ),
]


# ============ TXT 文件存储分类规则 ============

TXT_CATEGORIES = [
    ThreatCategory(
        name="IP黑名单列表",
        keywords=["iplists.firehol", "edrop", "spamhaus.org/drop", "spamhaus", "blocklist", "ipset"],
        storage_type="txt",
        mysql_table=None,
        txt_path="/home/spider/txt_spider/iplists_spider/data",
        description="纯IP黑名单列表",
        key_fields=["ip"],
        crawl_strategy="static",
    ),
    ThreatCategory(
        name="域名列表",
        keywords=["cubdomain", "xploredomains", "abtdomain", "afnic", "hole.cert.pl", "dns.pl", "thesiterank", "peekdomain"],
        storage_type="txt",
        mysql_table=None,
        txt_path="/home/spider/txt_spider/collect_domain/data",
        description="域名注册/更新列表",
        key_fields=["domain"],
        crawl_strategy="static",
    ),
    ThreatCategory(
        name="沙箱分析报告",
        keywords=["hybrid-analysis", "tria.ge", "capesandbox", "urlquery", "cuckoo.ee", "joesandbox"],
        storage_type="txt",
        mysql_table=None,
        txt_path="/home/spider/txt_spider/hybrid-analysis/data",
        description="沙箱分析报告/样本分析结果",
        key_fields=["md5", "sha256", "file_type", "malware_family", "verdict"],
        crawl_strategy="js",
    ),
    ThreatCategory(
        name="安全新闻/IOC",
        keywords=["any.run", "asec.ahnlab", "usom.gov.tr", "digitalside", "osint.digitalside"],
        storage_type="txt",
        mysql_table=None,
        txt_path="/home/journalism_spider/update_ioc",
        description="安全新闻/IOC更新",
        key_fields=["title", "url", "ioc_list", "published"],
        crawl_strategy="auto",
    ),
    ThreatCategory(
        name="网络钓鱼列表",
        keywords=["phishunt", "phishing-filter", "malware-filter"],
        storage_type="txt",
        mysql_table=None,
        txt_path="/home/spider/txt_spider/phish",
        description="钓鱼网站/诈骗列表(TXT)",
        key_fields=["domain", "url", "ip"],
        crawl_strategy="static",
    ),
    ThreatCategory(
        name="恶意样本下载",
        keywords=["95.217.89.49/daily", "index_of_daily"],
        storage_type="txt",
        mysql_table=None,
        txt_path="/home/spider/index_of_daily/data",
        description="恶意样本文件下载目录",
        key_fields=["filename", "md5", "size"],
        crawl_strategy="static",
    ),
    ThreatCategory(
        name="域名/URL/IOC文件",
        keywords=["zonefiles", "jeroengui", "swapon", "viewsforcash", "files.xz.com"],
        storage_type="txt",
        mysql_table=None,
        txt_path="/home/spider/txt_spider/zonefiles_spider/data",
        description="域名/URL/IOC原始文件下载",
        key_fields=["raw_data"],
        crawl_strategy="static",
    ),
]


# ============ 分类引擎 ============

class ThreatClassifier:
    """威胁情报分类器"""

    def __init__(self):
        self.mysql_rules = MYSQL_CATEGORIES
        self.txt_rules = TXT_CATEGORIES
        self.all_rules = MYSQL_CATEGORIES + TXT_CATEGORIES

    def classify(self, url: str, page_title: str = "", page_content: str = "") -> ThreatCategory:
        """
        对URL进行威胁情报分类
        
        策略：
        1. 优先匹配URL关键词
        2. 其次匹配域名
        3. 最后匹配页面标题/内容关键词
        """
        url_lower = url.lower()
        title_lower = page_title.lower()
        content_lower = page_content.lower()[:2000]

        # 合并所有文本用于匹配
        combined = f"{url_lower} {title_lower} {content_lower}"

        # 计算每条规则的匹配得分
        best_match = None
        best_score = 0

        for rule in self.all_rules:
            score = 0
            for kw in rule.keywords:
                kw_lower = kw.lower()
                if kw_lower in url_lower:
                    score += 10
                if kw_lower in title_lower:
                    score += 5
                if kw_lower in content_lower:
                    score += 3

            if score > best_score:
                best_score = score
                best_match = rule

        # 兜底：通用分类
        if best_match is None or best_score == 0:
            best_match = self._fallback_classify(url, title_lower, content_lower)

        return best_match

    def _fallback_classify(self, url: str, title: str, content: str) -> ThreatCategory:
        """兜底分类：根据通用特征判断"""
        # 如果是纯文本/文件下载
        if url.endswith(('.txt', '.csv', '.json', '.zip', '.gz')):
            return ThreatCategory(
                name="文件下载",
                keywords=[],
                storage_type="txt",
                mysql_table=None,
                txt_path="/home/spider/txt_spider/download_files/data",
                description="通用文件下载",
                key_fields=["raw_data"],
                crawl_strategy="static",
            )

        # 如果包含威胁情报常见词汇
        threat_words = ["ioc", "indicator", "threat", "malware", "malicious", "blocklist",
                        "blacklist", "reputation", "abuse", "attack", "compromise",
                        "phishing", "c2", "botnet", "ransomware", "exploit",
                        "vulnerability", "cve", "intelligence", "cyber"]
        for w in threat_words:
            if w in title or w in content:
                return ThreatCategory(
                    name="通用威胁情报",
                    keywords=[],
                    storage_type="mysql",
                    mysql_table="aggregate_reputation_db",
                    txt_path=None,
                    description="通用威胁情报（自动分类）",
                    key_fields=["url", "title", "content", "extracted_ioc"],
                    crawl_strategy="auto",
                )

        # 通用安全新闻/网站
        return ThreatCategory(
            name="通用网页",
            keywords=[],
            storage_type="mysql",
            mysql_table="cntd_news.news_all",
            txt_path=None,
            description="通用网页爬取",
            key_fields=["title", "content", "url", "published"],
            crawl_strategy="auto",
        )

    def list_categories(self) -> List[Dict]:
        """列出所有分类"""
        result = []
        for rule in self.all_rules:
            result.append({
                "name": rule.name,
                "keywords": rule.keywords[:3],
                "storage_type": rule.storage_type,
                "destination": rule.mysql_table or rule.txt_path,
                "key_fields": rule.key_fields,
            })
        return result


# ===== 全局分类器 =====
classifier = ThreatClassifier()
