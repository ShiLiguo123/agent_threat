"""
威胁情报工具 - 注册到 Agent
============================
将威胁情报爬虫能力注册为 Agent 可调用的工具
"""

from typing import Optional

from agent_threat.registry import ToolParameter, register_tool
from agent_threat.threat_crawler_v3 import threat_crawler
from agent_threat.threat_classifier import classifier
from agent_threat.news_crawler import crawl_news, crawl_news_batch
from agent_threat.smart_crawl import crawl as smart_crawl


def threat_crawl(url: str, force_category: Optional[str] = None) -> str:
    """
    爬取并分析威胁情报网站
    
    完整工作流：
    1. 自动分类URL的威胁数据类型
    2. 选择最优爬取策略（静态/代理/JS渲染）
    3. 提取该类型的关键字段
    4. 按规范存储到MySQL(45.129.8.133)或TXT文件
    
    Args:
        url: 目标网站URL
        force_category: 可选，强制指定分类（钓鱼链接/恶意IP/恶意SSL/暗网Tor/垃圾邮件/
                        C2僵尸网络/漏洞攻击代码/恶意软件样本/代理IP/IP黑名单列表/
                        域名列表/沙箱分析报告/安全新闻IOC）
    """
    report = threat_crawler.crawl_url(url, force_category)
    return threat_crawler.summary_report([report])


def threat_search(query: str, max_results: int = 3) -> str:
    """
    搜索威胁情报并自动爬取分析
    
    搜索关键词，自动爬取结果，分类提取并存储
    
    Args:
        query: 搜索关键词（如 "latest C2 botnet", "phishing sites April 2026"）
        max_results: 最大爬取结果数
    """
    reports = threat_crawler.crawl_search(query, max_results)
    return threat_crawler.summary_report(reports)


def threat_list_categories() -> str:
    """列出所有支持的威胁情报分类及存储目标"""
    cats = classifier.list_categories()
    lines = []
    lines.append("支持的情报分类及存储目标：")
    lines.append("=" * 80)
    for c in cats:
        dest = c["destination"] or "(动态创建)"
        fields = ', '.join(c["key_fields"][:5])
        more = "..." if len(c["key_fields"]) > 5 else ""
        lines.append(f"  📂 {c['name']}")
        lines.append(f"     存储: {c['storage_type']} → {dest}")
        lines.append(f"     字段: {fields}{more}")
        lines.append("")
    return '\n'.join(lines)


# ===== 注册工具 =====

register_tool(
    name="threat_crawl",
    description=(
        "【威胁情报】爬取并分析一个威胁情报网站URL，自动分类→爬取→提取字段→存储到数据库/文件。"
        "适用于爬取钓鱼列表、恶意IP、C2、Tor节点、漏洞库等安全网站。"
        "支持 force_category 强制指定分类。"
    ),
    handler=threat_crawl,
    parameters=[
        ToolParameter(name="url", type="string", description="目标威胁情报网站URL"),
        ToolParameter(name="force_category", type="string",
                      description="可选，强制指定分类名称（如'钓鱼链接'/'恶意IP'/'C2僵尸网络'/等）",
                      required=False),
    ],
)

register_tool(
    name="threat_search",
    description=(
        "【威胁情报】搜索互联网上的威胁情报信息，自动爬取结果并分类存储。"
        "输入关键词如'latest ransomware indicators'或'新C2服务器列表'，自动完成全流程。"
    ),
    handler=threat_search,
    parameters=[
        ToolParameter(name="query", type="string", description="威胁情报搜索关键词"),
        ToolParameter(name="max_results", type="integer", description="爬取结果数（默认3）", required=False),
    ],
)

register_tool(
    name="threat_list_categories",
    description=(
        "【威胁情报】列出所有支持的威胁情报分类及其对应的数据库表名/文件存储路径。"
        "包括每个分类的关键提取字段说明。"
    ),
    handler=threat_list_categories,
    parameters=[],
)

# ===== 新闻爬取工具 =====

register_tool(
    name="news_crawl",
    description=(
        "【新闻爬取】爬取新闻/文章网页，提取结构化内容（标题、时间、正文）"
        "并自动进行IOC威胁情报分析（IP、域名、URL、邮箱、MD5）。"
        "适用于新闻、安全文章、博客等。结果保存到 /home/shi/project_js/。"
    ),
    handler=crawl_news,
    parameters=[
        ToolParameter(name="url", type="string", description="要爬取的新闻/文章URL"),
    ],
)

register_tool(
    name="news_crawl_batch",
    description=(
        "【新闻批量爬取】批量爬取多个新闻网页，每个都进行IOC分析。"
        "适用于批量处理安全新闻链接。"
    ),
    handler=crawl_news_batch,
    parameters=[
        ToolParameter(name="urls", type="array", description="要爬取的URL列表（JSON数组）"),
    ],
)

# ===== 智能爬取工具 =====

register_tool(
    name="crawl",
    description=(
        "【智能爬取】自动判断URL是新闻还是威胁情报，选择最优方式处理。"
        "• 威胁情报站点（sslbl/feodo/phishtank/exploit-db等）→ 精确提取字段，入库MySQL 45.129.8.133"
        "• 新闻/文章站点（thehackernews/freebuf/安全客等）→ httpx+bs4提取，保存JSON到 /home/shi/project_js/"
        "用户只需给一个URL，无需指定类型。"
    ),
    handler=smart_crawl,
    parameters=[
        ToolParameter(name="url", type="string", description="目标网页URL（新闻或威胁情报都可以）"),
    ],
)
