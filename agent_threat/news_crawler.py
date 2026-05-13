"""
新闻爬虫工具 — 来自 agent_new
================================
使用 httpx + BeautifulSoup 爬取新闻文章，
自动提取标题/时间/正文/IOC。
"""

import asyncio, json, os, sys, hashlib, copy
from datetime import datetime
from urllib.parse import urlparse

# 引入 agent_new 的 IOC 提取器
_NEWS_TOOLS = "/home/shi/agent_new/tools"
if _NEWS_TOOLS not in sys.path:
    sys.path.insert(0, _NEWS_TOOLS)

from extract_iocs import extract_iocs


async def _crawl_news_async(url: str, timeout: int = 30) -> dict:
    """爬取新闻 URL，返回结构化 JSON"""
    import httpx
    from bs4 import BeautifulSoup

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=timeout,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    ) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        html = resp.text
        soup = BeautifulSoup(html, "html.parser")
        parsed = urlparse(url)
        host = parsed.netloc.lower().lstrip("www.")

        # Title
        title = ""
        if soup.title and soup.title.string:
            title = soup.title.string.strip()
        for meta in soup.find_all("meta"):
            n = meta.get("property", "") or meta.get("name", "")
            if n in ("og:title", "twitter:title") and meta.get("content"):
                title = meta["content"]; break

        # Publication time
        pub_time = ""
        for attr in ["article:published_time", "date", "pubdate", "dc.date", "datePublished"]:
            m = soup.find("meta", attrs={"property": attr}) or soup.find("meta", attrs={"name": attr})
            if m and m.get("content"):
                pub_time = m["content"][:25]; break
        if not pub_time:
            t = soup.find("time")
            if t and t.get("datetime"):
                pub_time = t["datetime"][:25]
        if not pub_time:
            for script in soup.find_all("script", type="application/ld+json"):
                try:
                    c = script.string or script.get_text()
                    if not c: continue
                    ld = json.loads(c)
                    if isinstance(ld, list): ld = ld[0]
                    for k in ["datePublished", "dateCreated", "dateModified", "uploadDate"]:
                        if k in ld: pub_time = ld[k][:25]; break
                    if pub_time: break
                except: pass

        # Body text
        body_text = ""
        article = soup.find("article") or soup.find("main")
        if article:
            body_text = article.get_text(separator="\n", strip=True)[:80000]
        else:
            body = copy.copy(soup.body) if soup.body else soup
            if body:
                for tag in body(["script", "style", "nav", "footer", "header", "aside"]):
                    tag.decompose()
                body_text = body.get_text(separator="\n", strip=True)[:80000]

        ioc_r = extract_iocs(body_text, html, url)

        return {
            "host": host,
            "title": title,
            "time": pub_time,
            "org_url": url,
            "body_text": body_text,
            "threat_score": ioc_r.get("threat_score", 0),
            "matched_keywords": ioc_r.get("matched_keywords", []),
            "news_type": ioc_r.get("news_type", "新闻"),
            "tags": ioc_r.get("tags", []),
            "ioc": {k: ioc_r[k] for k in ["domain", "ip", "url", "email", "md5"] if k in ioc_r}
        }


def crawl_news(url: str) -> str:
    """
    爬取新闻/文章网页，提取结构化内容并自动进行IOC分析。
    
    适用于新闻、安全文章、博客等。
    返回: 包含标题/正文/IOC的格式化报告
    
    Args:
        url: 目标网页URL
    """
    data = asyncio.run(_crawl_news_async(url))
    
    # 保存到 project_js
    out_dir = "/home/shi/project_js"
    os.makedirs(out_dir, exist_ok=True)
    fname = f"{data['host']}_{hashlib.md5(url.encode()).hexdigest()[:8]}.json"
    fp = os.path.join(out_dir, fname)
    with open(fp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    ioc = data["ioc"]
    ioc_total = sum(len(v) for v in ioc.values())
    
    return (
        f"## 爬取结果\n"
        f"**标题**: {data['title'][:100]}\n"
        f"**来源**: {data['host']}\n"
        f"**威胁评分**: {data['threat_score']}\n"
        f"**新闻类型**: {data['news_type']}\n"
        f"**标签**: {', '.join(data['tags'][:5])}\n"
        f"**IOC**: {ioc_total}个 (domain={len(ioc['domain'])} ip={len(ioc['ip'])} url={len(ioc['url'])} email={len(ioc['email'])} md5={len(ioc['md5'])})\n"
        f"**正文**: {len(data['body_text'])} 字符\n"
        f"**已保存**: {fp}\n"
        f"\n### 正文预览\n{data['body_text'][:500]}\n"
    )


def crawl_news_batch(urls: list) -> str:
    """批量爬取多个新闻URL"""
    async def run():
        sem = asyncio.Semaphore(3)
        async def one(url):
            async with sem:
                return await _crawl_news_async(url)
        tasks = [one(u) for u in urls]
        return await asyncio.gather(*tasks)
    
    results = asyncio.run(run())
    lines = [f"批量爬取完成: {len(results)}个"]
    for r in results:
        ioc = r.get("ioc", {})
        total = sum(len(v) for v in ioc.values())
        lines.append(f"  ✅ {r['host']} - {r['title'][:50]} (IOC:{total})")
    return "\n".join(lines)
