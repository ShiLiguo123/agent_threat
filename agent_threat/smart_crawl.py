"""
智能爬虫 — 自动判断新闻/威胁情报并路由
========================================
用户只需说"爬这个URL"，系统自动：
1. 用 threat_classifier 判断URL类型
2. 匹配威胁情报站点 → threat_crawler_v3（入库）
3. 不匹配 → news_crawler（httpx+bs4，保存JSON）
"""

from agent_threat.threat_classifier import classifier
from agent_threat.threat_crawler_v3 import threat_crawler
from agent_threat.news_crawler import crawl_news as _news_crawl

# 已知的威胁情报站点关键词（命中就走威胁入库）
THREAT_KEYWORDS = [
    "sslbl.abuse.ch", "feodotracker.abuse.ch", "abuse.ch",
    "aa419.org", "fakebank", "phishtank",
    "cxsecurity.com", "exploit-db.com", "packetstormsecurity",
    "nusenu.github.io", "dan.me.uk/tornodes", "tor-stats.darklab",
    "badip.com", "hax.or.id", "proxy-list.download",
    "labs.inquest.net", "criminalip.io",
    "xforce.ibmcloud.com", "vxvault.net",
    "beian88.com", "cnnvd.org.cn", "cnvd.org.cn",
    "abuseipdb.com", "spamhaus.org", "dns.pl",
    "inquest.net", "repdb",
]

# 已知的新闻站点关键词（命中就走新闻爬取）
NEWS_KEYWORDS = [
    "thehackernews.com", "bleepingcomputer.com", "securityweek.com",
    "darkreading.com", "therecord.media", "krebsonsecurity.com",
    "ti.qianxin.com", "freebuf.com", "anquanke.com",
    "nosec.org", "secrss.com", "securityaffairs.com",
    "infosecurity-magazine.com", "cybernews.com",
    "gov-info-security.com", "helpnetsecurity.com",
    "blog.", "/blog/", "/news/", "/article/",
]


def crawl(url: str) -> str:
    """
    智能爬取 — 自动判断URL是新闻还是威胁情报，选择最优方式。
    
    流程：
    1. 用关键词匹配URL → 判断是新闻/威胁/未知
    2. 威胁情报 → 用 v3 引擎精确提取字段 → 入库MySQL
    3. 新闻 → 用 httpx+bs4+IOC提取 → 保存JSON到 project_js
    4. 未知 → 先用新闻方式（快），正文太少则提示
    
    Args:
        url: 目标网页URL
    """
    url_lower = url.lower()
    
    # 1. 判断类型
    is_threat = any(kw in url_lower for kw in THREAT_KEYWORDS)
    is_news = any(kw in url_lower for kw in NEWS_KEYWORDS)
    
    # 2. 用 classifier 辅助判断
    cat = classifier.classify(url)
    is_threat = is_threat or cat.storage_type == "mysql"
    
    # 3. 路由
    if is_threat and not is_news:
        # 走威胁情报入库
        report = threat_crawler.crawl_url(url)
        return threat_crawler.summary_report([report])
    else:
        # 走新闻爬取
        result = _news_crawl(url)
        return result
