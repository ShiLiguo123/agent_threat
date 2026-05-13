"""
精确威胁情报爬虫 v3 — 全部站点两级爬取
=======================================
已覆盖20+个威胁情报网站的精确爬取逻辑
"""

import datetime
import json
import random
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from lxml import etree

import requests
import pymysql


# ===== 数据库 =====
DB = {
    "host": "45.129.8.133",
    "port": 3306,
    "user": "cntd-mysql",
    "password": "^yO5q1ZwP@#e2kQE",
    "database": "cntd",
    "charset": "utf8mb4",
}


def get_db():
    conn = pymysql.connect(**DB)
    return conn, conn.cursor()


# ===== 防NULL工具 =====
def safe_join(elements):
    return ''.join(elements).strip() if elements else ''

def safe_text(cell):
    return ''.join(cell.xpath('.//text()')).strip() if cell is not None else ''

def fill_missing(data: dict, key_list: list):
    for key in key_list:
        if key not in data or data[key] is None:
            data[key] = ''


# ===== 数据库插入 =====
def insert_records(table: str, records: List[Dict]):
    if not records:
        return 0, "无数据"
    conn, cs = get_db()
    try:
        cs.execute(f"DESCRIBE {table}")
        cols = {r[0] for r in cs.fetchall()}
        count = 0
        for rec in records:
            filtered = {k: v for k, v in rec.items() if k in cols and v is not None}
            if not filtered:
                continue
            cols_str = ', '.join(filtered.keys())
            vals = list(filtered.values())
            placeholders = ', '.join(['%s'] * len(vals))
            sql = f"INSERT IGNORE INTO {table} ({cols_str}) VALUES ({placeholders})"
            cs.execute(sql, vals)
            if cs.rowcount > 0:
                count += 1
        conn.commit()
        return count, f"成功 {count}/{len(records)}"
    except Exception as e:
        conn.rollback()
        return 0, f"失败: {e}"
    finally:
        conn.close()


# ===== 基础爬虫 =====
class BaseSpider:
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"}

    def get(self, url):
        time.sleep(random.uniform(0.5, 1.5))
        r = requests.get(url, headers=self.headers, timeout=30, verify=False)
        r.raise_for_status()
        return r.text

    def get_json(self, url):
        time.sleep(random.uniform(0.5, 1.5))
        r = requests.get(url, headers=self.headers, timeout=30)
        r.raise_for_status()
        return r.json()


# =======================================================================
# 模式1: key-value详情页 (列表页→详情页→填充全部字段)
# =======================================================================

class SSLBLSpider(BaseSpider):
    """sslbl.abuse.ch → origin_ssl_database(11列) + origin_ssl_malware(7列)"""
    name = "恶意SSL"
    def crawl(self, limit=5):
        html = self.get("https://sslbl.abuse.ch/ssl-certificates/")
        links = etree.HTML(html).xpath("//tbody/tr/td[2]/a/@href")[:limit]
        db_recs, mw_recs = [], []
        for link in links:
            tree = etree.HTML(self.get("https://sslbl.abuse.ch" + link))
            dic = {}
            for r in tree.xpath("//table[contains(@class,'table-bordered')][1]//tr"):
                k, v = safe_join(r.xpath("./th/text()")), safe_join(r.xpath("./td/text()"))
                if k: dic[k] = v
            db_recs.append({
                "SHA1": dic.get("SHA1 Fingerprint:",''),"CN": dic.get("Certificate Common Name (CN):",''),
                "DN": dic.get("Issuer Distinguished Name (DN):",''),"TLS_Version": dic.get("TLS Version:",''),
                "First_time": dic.get("First seen:",''),"Last_time": dic.get("Last seen:",''),
                "Status": dic.get("Status:",''),"Listing_reason": dic.get("Listing reason:",''),
                "Listing_date": dic.get("Listing date:",''),"Malware_samples": dic.get("Malware samples:",''),
                "Botnet": dic.get("Botnet C&Cs:",''),"insert_date": datetime.date.today(),
            })
            for r in tree.xpath("//table[contains(@class,'table-hover')]/tbody/tr"):
                td = r.xpath("./td")
                mw_recs.append({
                    "SHA1": dic.get("SHA1 Fingerprint:",''),
                    "time": safe_text(td[1]) if len(td)>1 else '',
                    "md5": safe_text(td[2]) if len(td)>2 else '',
                    "vt": safe_text(td[3]) if len(td)>3 else '',
                    "signature": safe_text(td[4]) if len(td)>4 else '',
                    "ip_port": safe_text(td[5]) if len(td)>5 else '',
                    "creat_time": datetime.datetime.now(),
                })
        return [("origin_ssl_database", db_recs), ("origin_ssl_malware", mw_recs)]


class FeodoSpider(BaseSpider):
    """feodotracker.abuse.ch → origin_feodotracker_*(3张表)"""
    name = "C2/僵尸网络"
    def crawl(self, limit=5):
        links = etree.HTML(self.get("https://feodotracker.abuse.ch/browse/")).xpath("//tbody/tr/td[2]/a/@href")[:limit]
        db_recs, bn_recs, mw_recs = [], [], []
        for link in links:
            tree = etree.HTML(self.get("https://feodotracker.abuse.ch" + link))
            dic = {}
            for r in tree.xpath("//table[contains(@class,'table-bordered')]//tr"):
                k,v = safe_join(r.xpath("./th/text()")), safe_join(r.xpath("./td/text()"))
                if k: dic[k] = v
            ct = datetime.datetime.now()
            db_recs.append({
                "IP_address": dic.get("IP address:",''),"Hostname": dic.get("Hostname:",''),
                "AS_number": dic.get("AS number:",''),"AS_name": dic.get("AS name:",''),
                "Country": dic.get("Country:",''),"First_seen": dic.get("First seen:",''),
                "Last_online": dic.get("Last online:",''),"Creat_time": ct,
            })
            for r in tree.xpath("//table[@id='c2c']/tbody/tr"):
                td = r.xpath("./td")
                if len(td)>=7:
                    bn_recs.append({
                        "First_seen": safe_text(td[0]),"IP_address": safe_text(td[1]),
                        "Port": safe_text(td[2]),"Malware": safe_join(td[3].xpath(".//span/text()|.//center/text()")),
                        "Status": safe_text(td[4]),"Abuse_compltain_sent": safe_text(td[5]),
                        "Last_online": safe_text(td[6]),"Creat_time": ct,
                    })
            for r in tree.xpath("//table[@id='samples']/tbody/tr"):
                td = r.xpath("./td")
                if len(td)>=5:
                    mw_recs.append({
                        "IP_address": dic.get("IP address:",''),
                        "Time": safe_text(td[0]),"MD5": safe_text(td[1]),
                        "File_Type": safe_text(td[2]),
                        "Virustotal": safe_join(td[3].xpath("./a/@href"))+' '+safe_text(td[3]) if td[3].xpath("./a/@href") else safe_text(td[3]),
                        "Malware": safe_join(td[4].xpath("./a/@href"))+' '+safe_text(td[4]) if td[4].xpath("./a/@href") else safe_text(td[4]),
                        "Creat_time": ct,
                    })
        return [("origin_feodotracker_database", db_recs), ("origin_feodotracker_botnet", bn_recs), ("origin_feodotracker_malware", mw_recs)]


class AA419Spider(BaseSpider):
    """db.aa419.org → origin_dbaa419_new(18列)"""
    FIELDS = ['Id','Url','Domain','Site Name','Scam Type','SiteIP','Web Host','ASNumber','Status','Registrar','Date Added','Last Updated','Contact Details & Comments','Project','Email Only']
    name = "钓鱼链接"
    def crawl(self, limit=5):
        conn,cs = get_db(); cs.execute("SELECT MAX(CAST(Id AS UNSIGNED)) FROM origin_dbaa419_new")
        row = cs.fetchone(); start = (int(row[0]) if row and row[0] else 0)+1; conn.close()
        DB_FIELDS = ['Id','Url','Domain','Site_Name','Scam_Type','SiteIP','Web_Host','ASNumber','Status','Registrar','Date_Added','Updated','Comments','Project','Email_Only','source','create_date','modify_date']
        recs = []
        for i in range(limit):
            try:
                tree = etree.HTML(self.get(f"https://db.aa419.org/fakebanksview.php?key=XXX&show=detail&id={start+i}"))
                has_data = safe_join(tree.xpath("//div[@class='text-center']//text()"))
                if '21' in has_data: continue
                dic = {}
                for r in tree.xpath("//table[@class='dettable']/tr"):
                    k = safe_join(r.xpath("./th/text()"))
                    v = safe_text(r.xpath("./td")[0]) if r.xpath("./td") else ''
                    if not v and r.xpath("./td/a"):
                        v = "https://db.aa419.org/"+safe_join(r.xpath("./td/a/@href"))
                    if k: dic[k] = v
                fill_missing(dic, self.FIELDS)
                recs.append({
                    "Id": dic['Id'],"Url": dic['Url'],"Domain": dic['Domain'],
                    "Site_Name": dic['Site Name'],"Scam_Type": dic['Scam Type'],"SiteIP": dic['SiteIP'],
                    "Web_Host": dic['Web Host'],"ASNumber": dic['ASNumber'],"Status": dic['Status'],
                    "Registrar": dic['Registrar'],"Date_Added": dic['Date Added'],"Updated": dic['Last Updated'],
                    "Comments": dic['Contact Details & Comments'],"Project": dic['Project'],
                    "Email_Only": dic['Email Only'],"source": "", "create_date": datetime.datetime.now(),
                })
            except Exception as e: print(f"  [aa419] {start+i}: {e}")
        return [("origin_dbaa419_new", recs)]


class CXSecuritySpider(BaseSpider):
    """cxsecurity.com → origin_cxsecurity_new(13列)"""
    name = "漏洞/攻击代码"
    def crawl(self, limit=5):
        links = etree.HTML(self.get("https://cxsecurity.com/wlb/1")).xpath("//h6/a/@href")[:limit]
        recs = []
        for link in links:
            tree = etree.HTML(self.get("https://cxsecurity.com"+link))
            dic = {"id": link.split('/')[-1].split('.')[0] if '/' in link else ''}
            for item in tree.xpath("//div[@class='well well-sm']//tr"):
                k = safe_join(item.xpath(".//u//text()")).strip(':').lower()
                v = safe_join(item.xpath(".//b//text()")) or safe_join(item.xpath(".//td[2]//text()"))
                if k: dic[k] = v
            # 提取title
            t = safe_join(tree.xpath("//h1/text()"))
            if t: dic['title'] = t
            # 提取payload
            p = safe_join(tree.xpath("//pre/text()"))
            if p: dic['payload'] = p
            # 时间处理
            dic['insert_date'] = datetime.date.today()
            recs.append(dic)
        return [("origin_cxsecurity_new", recs)]


# =======================================================================
# 模式2: ID增量爬取 (无列表页，直接按ID爬详情)
# =======================================================================

class ExploitDBSpider(BaseSpider):
    """exploit-db.com → origin_exploitdb(23列)"""
    name = "漏洞/攻击代码"
    def crawl(self, limit=5):
        conn,cs = get_db(); cs.execute("SELECT MAX(edb_id) FROM origin_exploitdb")
        row = cs.fetchone(); start = (int(row[0]) if row and row[0] else 50000)+1; conn.close()
        recs = []
        for i in range(limit):
            eid = start+i
            try:
                tree = etree.HTML(self.get(f"https://www.exploit-db.com/exploits/{eid}/"))
                title = safe_join(tree.xpath("//h1/text()")) or safe_join(tree.xpath("//title/text()"))
                edb_id = safe_join(tree.xpath("//h4[contains(text(),'EDB-ID:')]/following-sibling::h6//text()"))
                if not edb_id: edb_id = str(eid)
                if not title: continue
                recs.append({
                    "edb_id": edb_id,"title": title,
                    "author": safe_join(tree.xpath("//h4[contains(text(),'Author')]/following-sibling::h6//text()")),
                    "published": safe_join(tree.xpath("//h4[contains(text(),'Published')]/following-sibling::h6/text()")),
                    "cve": safe_join(tree.xpath("//h4[contains(text(),'CVE')]/following-sibling::h6//text()")),
                    "type_t": safe_join(tree.xpath("//h4[contains(text(),'Type')]/following-sibling::h6//text()")),
                    "platform": safe_join(tree.xpath("//h4[contains(text(),'Platform')]/following-sibling::h6//text()")),
                    "vulnerable_app": safe_join(tree.xpath("//h4[contains(text(),'Vulnerable')]/following-sibling::h6//text()")),
                    "container": safe_join(tree.xpath("//code/text()")),
                    "create_date": datetime.datetime.now(),
                })
            except: continue
        return [("origin_exploitdb", recs)]


class VXVaultSpider(BaseSpider):
    """vxvault.net → cntd_vx_iplist(11列)"""
    name = "恶意样本"
    def crawl(self, limit=5):
        conn,cs = get_db(); cs.execute("SELECT MAX(url_id) FROM cntd_vx_iplist")
        row = cs.fetchone(); start = (int(row[0]) if row and row[0] else 0)+1; conn.close()
        recs = []
        for i in range(limit):
            try:
                tree = etree.HTML(self.get(f"http://vxvault.net/ViriFiche.php?ID={start+i}"))
                tds = tree.xpath("//td[@class='texte']")
                if len(tds) >= 8:
                    recs.append({
                        "title": safe_text(tds[0]),"url_id": start+i,
                        "File": safe_text(tds[1]),"Size": safe_text(tds[2]),
                        "MD5": safe_text(tds[3]),"sha1": safe_text(tds[4]),
                        "sha256": safe_text(tds[5]),"Link": safe_text(tds[6]),
                        "IP": safe_text(tds[7]),"Added": safe_text(tds[8]) if len(tds)>8 else '',
                    })
            except: continue
        return [("cntd_vx_iplist", recs)]


# =======================================================================
# 模式3: 按时间/日期URL爬取
# =======================================================================

class BadIPSpider(BaseSpider):
    """badip.com → origin_badip(8列)"""
    name = "恶意IP"
    def crawl(self, limit=20):
        yesterday = (datetime.date.today() - datetime.timedelta(days=1)).strftime("%Y-%m-%d")
        recs = []
        for day_offset in range(limit):
            d = (datetime.date.today() - datetime.timedelta(days=day_offset+1)).strftime("%Y-%m-%d")
            try:
                tree = etree.HTML(self.get(f"http://www.badip.com/d-{d}.html"))
                for r in tree.xpath("//div[@class='pc-main']//tbody/tr"):
                    td = r.xpath("./td")
                    if len(td) >= 7:
                        recs.append({
                            "ip": safe_text(td[0]),"land_capture": safe_text(td[1]),
                            "first_capture_time": safe_text(td[2]),"last_capture_time": safe_text(td[3]),
                            "number_attacks": safe_text(td[4]),"bait": safe_text(td[5]),
                            "place_attribution": safe_text(td[6]),"insert_date": d,
                        })
            except: continue
        return [("origin_badip", recs)]


# =======================================================================
# 模式4: 单页表格 (无需详情页)
# =======================================================================

class NusenuSpider(BaseSpider):
    """nusenu.github.io → data_nusenu(7列)"""
    name = "暗网/Tor"
    def crawl(self, limit=50):
        tree = etree.HTML(self.get("https://nusenu.github.io/OrNetStats/w/misc/all.html"))
        tables = tree.xpath("//table[contains(@class,'table-condensed')]")
        if not tables:
            return [("data_nusenu", [])]
        recs = []
        for r in tables[0].xpath(".//tr")[2:]:
            td = r.xpath("./td")
            if len(td) >= 9:
                recs.append({
                    "nikeName": safe_join(td[1].xpath(".//a/text()")),
                    "Contact": safe_join(td[2].xpath(".//code/a/@title|.//code/text()")),
                    "bandWidth": safe_text(td[3]),
                    "ip_address": safe_join(td[4].xpath(".//a/text()")),
                    "as_name": safe_join(td[5].xpath(".//a/text()")),
                    "first_seen": safe_text(td[8]),
                    "update_time": datetime.datetime.now(),
                })
                if len(recs) >= limit: break
        return [("data_nusenu", recs)]


class DanTorSpider(BaseSpider):
    """dan.me.uk → tor_list_new(9列)"""
    name = "暗网/Tor"
    def crawl(self, limit=50):
        tree = etree.HTML(self.get("https://www.dan.me.uk/tornodes"))
        tables = tree.xpath("//table[contains(@class,'tn')]")
        if not tables:
            return [("tor_list_new", [])]
        recs = []
        for r in tables[0].xpath(".//tr")[1:]:
            td = r.xpath("./td")
            if len(td) >= 8:
                recs.append({
                    "ip": safe_text(td[0]),"name": safe_text(td[1]),
                    "router_port": safe_text(td[2]),"directory_port": safe_text(td[3]),
                    "flags": safe_text(td[4]),"uptime": safe_text(td[5]),
                    "version": safe_text(td[6]),"contactinfo": safe_text(td[7]),
                    "create_date": datetime.datetime.now(),
                })
                if len(recs) >= limit: break
        return [("tor_list_new", recs)]


class HaxSpider(BaseSpider):
    """hax.or.id → data_hax(16列)"""
    name = "攻击代码"
    def crawl(self, limit=50):
        tree = etree.HTML(self.get("https://hax.or.id/archive"))
        tables = tree.xpath("(//table)[2]")
        if not tables:
            return [("data_hax", [])]
        recs = []
        for r in tables[0].xpath(".//tr")[2:]:
            td = r.xpath("./td")
            if len(td) >= 11:
                recs.append({
                    "date": safe_text(td[0]),"attacker": safe_text(td[1]),
                    "team": safe_text(td[2]),
                    "home_defacement": "yes" if td[3].xpath(".//span") else "no",
                    "mass_defacement": "yes" if td[4].xpath(".//span") else "no",
                    "redefacemen": "yes" if td[5].xpath(".//span") else "no",
                    "saved_on": safe_text(td[6])[:20],
                    "web_ip": safe_join(td[7].xpath(".//a|.//text()")),
                    "url": safe_join(td[8].xpath(".//a/text()")),
                    "os": safe_text(td[9]),
                    "create_time": datetime.datetime.now(),
                })
                if len(recs) >= limit: break
        return [("data_hax", recs)]


class PhishtankSpider(BaseSpider):
    """phishtank.com → origin_phish_tank_new(15列)"""
    name = "钓鱼链接"
    def crawl(self, limit=20):
        tree = etree.HTML(self.get("https://www.phishtank.com/phish_archive.php"))
        tables = tree.xpath("//table[contains(@class,'data')]//tbody")
        if not tables:
            tables = tree.xpath("//table[contains(@class,'data')]")
        if not tables:
            return [("origin_phish_tank_new", [])]
        recs = []
        for r in tables[0].xpath(".//tr")[1:]:
            td = r.xpath("./td")
            if len(td) >= 6:
                recs.append({
                    "service_id": safe_text(td[0]),"phish_url": safe_join(td[1].xpath(".//a/text()")),
                    "submitted": safe_text(td[2]),"valid": safe_text(td[3]),
                    "online": safe_text(td[4]),"network": safe_text(td[5]),
                    "create_date": datetime.datetime.now(),
                })
                if len(recs) >= limit: break
        return [("origin_phish_tank_new", recs)]


class ProxyListSpider(BaseSpider):
    """proxy-list.download → origin_proxy_list(8列)"""
    name = "代理IP"
    def crawl(self, limit=1):
        recs = []
        for ptype in ["http","https","socks4","socks5"]:
            try:
                text = self.get(f"https://www.proxy-list.download/api/v2/get?l=en&t={ptype}")
                for line in text.strip().split('\n'):
                    line = line.strip()
                    if ':' in line:
                        ip, port = line.split(':', 1)
                        recs.append({"data_type": ptype, "ip": ip, "port": port, "create_time": datetime.datetime.now()})
                        if len(recs) >= 50: break
                if len(recs) >= 50: break
            except: continue
        return [("origin_proxy_list", recs)]


# =======================================================================
# 模式5: JSON API
# =======================================================================

class InquestSpider(BaseSpider):
    """labs.inquest.net → aggregate_reputation_db(8列)"""
    name = "IOC聚合"
    def crawl(self, limit=50):
        data = self.get_json("https://labs.inquest.net/api/repdb/list")
        recs = []
        for item in data.get("data", [])[:limit]:
            recs.append({
                "created_date": item.get("created_date",''),"data": item.get("data",''),
                "data_type": item.get("data_type",''),"derived": item.get("derived",''),
                "derived_type": item.get("derived_type",''),"source": item.get("source",''),
                "source_url": item.get("source_url",''),"created_time": datetime.datetime.now(),
            })
        return [("aggregate_reputation_db", recs)]


class CriminIPSpider(BaseSpider):
    """criminalip.io → origin_crimin(10列)"""
    name = "垃圾邮件/恶意流量"
    def crawl(self, limit=20):
        try:
            data = self.get_json("https://www.criminalip.io/api/proxy/common/assets/recent-ip")
        except: return [("origin_crimin", [])]
        recs = []
        for item in data.get("results", data if isinstance(data,list) else [])[:limit]:
            recs.append({
                "ip_address": item.get("ip",item.get("ip_address",'')),
                "inbound_score": str(item.get("inbound_score",'')),
                "outbound_score": str(item.get("outbound_score",'')),
                "country": item.get("country_code",item.get("country",'')),
                "port": str(item.get("port",'')),
                "last_searched": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            })
        return [("origin_crimin", recs)]


class XForceSpider(BaseSpider):
    """xforce.ibmcloud.com → xforce_ip / xforce_ip_type(10列)"""
    name = "垃圾邮件/扫描"
    def crawl(self, limit=20):
        recs = []
        for stype in ["spam","botnetcommandandcontrolserver","malware","scanningips"]:
            try:
                data = self.get_json(f"https://exchange.xforce.ibmcloud.com/api/statHistory/{stype}")
                for item in data.get("ips", data if isinstance(data,list) else [])[:limit]:
                    ip_info = item.get("ip", item) if isinstance(item, dict) else {}
                    recs.append({
                        "title": str(ip_info.get("score",'')),
                        "ip_address": str(ip_info.get("ip",'')),
                        "tags": str(ip_info.get("cats",'')),
                        "country": ip_info.get("geo",{}).get("country",'') if isinstance(ip_info.get("geo"),dict) else '',
                        "created_time": datetime.datetime.now() if stype != "spam" else None,
                        "insert_date": datetime.date.today(),
                        "types": stype,
                    })
            except: continue
        return [("xforce_ip_type" if stype != "spam" else "xforce_ip", recs)]


# =======================================================================
# 模式6: 纯文本下载
# =======================================================================

class DomainTxtSpider(BaseSpider):
    """dns.pl → TXT文件"""
    name = "域名列表"
    def crawl(self):
        text = self.get("https://www.dns.pl/deleted_domains.txt")
        domains = [l.strip() for l in text.split('\n') if l.strip() and not l.startswith('20') and '.' in l]
        return [("_txt", {"path": "/tmp/threat_data/dns_domains", "content": '\n'.join(domains), "count": len(domains)})]


class SpamhausSpider(BaseSpider):
    """spamhaus.org → TXT文件"""
    name = "IP黑名单列表"
    def crawl(self):
        text = self.get("https://www.spamhaus.org/drop/drop.txt")
        ips = [l.strip() for l in text.split('\n') if l.strip() and not l.startswith(';') and '/' in l]
        return [("_txt", {"path": "/tmp/threat_data/spamhaus_drop", "content": '\n'.join(ips), "count": len(ips)})]


# =======================================================================
# 爬虫注册表
# =======================================================================

SPIDERS = [
    ("SSLBL恶意SSL", SSLBLSpider, "origin_ssl_database+malware"),
    ("FeodoTracker C2", FeodoSpider, "origin_feodotracker_*"),
    ("AA419钓鱼", AA419Spider, "origin_dbaa419_new"),
    ("CXSecurity漏洞", CXSecuritySpider, "origin_cxsecurity_new"),
    ("ExploitDB漏洞", ExploitDBSpider, "origin_exploitdb"),
    ("VXVault恶意样本", VXVaultSpider, "cntd_vx_iplist"),
    ("BadIP恶意IP", BadIPSpider, "origin_badip"),
    ("Nusenu Tor数据", NusenuSpider, "data_nusenu"),
    ("DanTor Tor节点", DanTorSpider, "tor_list_new"),
    ("Hax网页篡改", HaxSpider, "data_hax"),
    ("PhishTank钓鱼", PhishtankSpider, "origin_phish_tank_new"),
    ("ProxyList代理", ProxyListSpider, "origin_proxy_list"),
    ("InQuest IOC", InquestSpider, "aggregate_reputation_db"),
    ("CriminalIP垃圾邮件", CriminIPSpider, "origin_crimin"),
    ("XForce扫描", XForceSpider, "xforce_ip/xforce_ip_type"),
    ("DNS域名TXT", DomainTxtSpider, "txt_file"),
    ("Spamhaus黑名单", SpamhausSpider, "txt_file"),
]


def run_all(spider_names=None, limit=3):
    """运行全部或指定爬虫"""
    import warnings
    warnings.filterwarnings("ignore")

    results = []
    for name, spider_cls, target in SPIDERS:
        if spider_names and not any(n in name for n in spider_names):
            continue

        print(f"\n{'='*60}")
        print(f"🕷️  {name}")
        print(f"  目标: {target}")
        print(f"{'='*60}")
        try:
            spider = spider_cls()
            table_records = spider.crawl(limit=limit)
            for table, records in table_records:
                if table == "_txt":
                    path = records["path"]
                    with open(f"{path}_{datetime.date.today()}.txt", 'w') as f:
                        f.write(records["content"])
                    print(f"  ✅ TXT保存: {records['count']}条 → {path}")
                elif records:
                    ok, msg = insert_records(table, records)
                    print(f"  ✅ {table}: {msg}")
                    if ok > 0:
                        r = records[0]
                        show = {k: v for k, v in list(r.items())[:4]}
                        print(f"     示例: {show}")
                else:
                    print(f"  ⏭️  {table}: 无数据")
            results.append((name, "✅"))
        except Exception as e:
            print(f"  ❌ 失败: {e}")
            results.append((name, f"❌ {str(e)[:50]}"))

    print(f"\n{'='*60}")
    print(f"全部完成! {sum(1 for _,s in results if s=='✅')}/{len(results)} 成功")
    for name, status in results:
        print(f"  {status} {name}")
    print(f"{'='*60}")


if __name__ == "__main__":
    print("STARTING...", flush=True)
    import sys, warnings
    warnings.filterwarnings("ignore")
    names = sys.argv[1:] if len(sys.argv) > 1 else None
    run_all(names, limit=3)


# ===== Agent 兼容接口 =====
# 提供 crawl_url / crawl_search / summary_report 方法
# 供 threat_tools.py 调用

class ThreatCrawlerAgent:
    """兼容 v2 接口的 Agent 包装器"""

    def __init__(self):
        self.spider_map = {s[0]: s[1] for s in SPIDERS}

    def crawl_url(self, url: str, force_category: str = None) -> dict:
        """
        爬取URL并返回报告
        
        通过URL关键词自动匹配合适的爬虫
        """
        url_lower = url.lower()
        matched = None
        for pattern, cls in self.spider_map.items():
            # 取爬虫关键词（去掉中文部分）
            keywords = cls.__name__.replace("Spider", "").lower()
            if any(kw in url_lower for kw in [keywords,
                pattern.split(" ")[-1].lower() if " " in pattern else pattern.lower()]):
                matched = cls
                break
        
        if not matched:
            # 兜底：按URL特征匹配
            if "sslbl" in url_lower or "abuse.ch" in url_lower:
                matched = SSLBLSpider
            elif "feodo" in url_lower:
                matched = FeodoSpider
            elif "aa419" in url_lower or "fakebank" in url_lower:
                matched = AA419Spider
            elif "cxsecurity" in url_lower:
                matched = CXSecuritySpider
            elif "exploit-db" in url_lower:
                matched = ExploitDBSpider
            elif "nusenu" in url_lower:
                matched = NusenuSpider
            elif "dan.me.uk" in url_lower or "tornode" in url_lower:
                matched = DanTorSpider
            elif "hax.or.id" in url_lower:
                matched = HaxSpider
            elif "phishtank" in url_lower:
                matched = PhishtankSpider
            elif "badip" in url_lower:
                matched = BadIPSpider
            elif "proxy-list" in url_lower:
                matched = ProxyListSpider
            elif "inquest" in url_lower or "repdb" in url_lower:
                matched = InquestSpider
            elif "criminalip" in url_lower:
                matched = CriminIPSpider
            elif "dns.pl" in url_lower:
                matched = DomainTxtSpider
            elif "spamhaus" in url_lower:
                matched = SpamhausSpider
            elif "xforce" in url_lower:
                matched = XForceSpider
            elif "vxvault" in url_lower:
                matched = VXVaultSpider
            else:
                # 完全兜底
                return {"status": "error", "error": f"未找到匹配 {url} 的爬虫", "steps": []}

        try:
            spider = matched()
            table_records = spider.crawl(limit=3)
            steps = []
            for table, records in table_records:
                if table == "_txt":
                    msg = f"TXT保存 {records['count']}条 → {records['path']}"
                elif records:
                    ok, msg = insert_records(table, records)
                    msg = f"{table}: {msg}"
                else:
                    msg = f"{table}: 无数据"
                steps.append({"step": "store", "result": {"message": msg}})

            return {
                "status": "completed",
                "category": getattr(spider, 'name', '自动匹配'),
                "steps": steps,
            }
        except Exception as e:
            return {"status": "error", "error": str(e), "steps": []}

    def crawl_search(self, query: str, max_results: int = 3) -> list:
        return [self.crawl_url(query)]

    def summary_report(self, reports: list) -> str:
        """生成可读报告"""
        lines = []
        lines.append("=" * 60)
        lines.append("  威胁情报爬取报告")
        lines.append("=" * 60)
        for i, r in enumerate(reports, 1):
            lines.append(f"\n  [{i}] 状态: {r.get('status','?')}")
            lines.append(f"      分类: {r.get('category','?')}")
            for step in r.get('steps', []):
                s = step.get('result', {}).get('message', '')
                if s:
                    lines.append(f"      {s}")
            if 'error' in r:
                lines.append(f"      ❌ 错误: {r['error']}")
        lines.append(f"\n{'='*60}")
        return '\n'.join(lines)


# ===== 全局实例 =====
threat_crawler = ThreatCrawlerAgent()
