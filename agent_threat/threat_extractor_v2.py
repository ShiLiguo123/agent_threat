"""
精确字段提取器 2.0
================
为每个已知威胁情报网站建立精确的XPath/CSS字段映射，
确保提取的字段与数据库表名一一对应。

策略：
1. 已知网站 → 使用精确XPath（从现有爬虫脚本学习）
2. 未知网站 → 使用智能HTML分析+字段推断
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple
from lxml import etree


# ============ 场提取器 ============

class FieldExtractor:
    """
    根据网站URL匹配合适的提取策略
    每个策略指定了：XPath提取路径 → 数据库字段名 的映射
    """

    def __init__(self):
        # 网站URL特征 → 提取规则
        self._site_rules = self._build_rules()

    def _build_rules(self) -> Dict[str, Dict]:
        """建立网站URL特征到提取规则的映射"""
        return {

            # ====== feodotracker.abuse.ch (列表页) ======
            "feodotracker.abuse.ch": {
                "type": "html_table",
                "table_xpath": "//table",
                "field_map": {
                    0: "First_seen",
                    1: "IP_address",
                    2: "Malware",
                    3: "Status",
                },
                "table_name": "origin_feodotracker_botnet",
                "target_keys": ["IP_address", "Malware", "Status", "First_seen"],
            },

            # ====== sslbl.abuse.ch (列表页) ======
            "sslbl.abuse.ch": {
                "type": "html_table",
                "table_xpath": "//table",
                "field_map": {
                    0: "time",
                    1: "SHA1",
                },
                "table_name": "origin_ssl_malware",
                "target_keys": ["SHA1", "time"],
            },

            # ====== dan.me.uk/tornodes ======
            "dan.me.uk/tornodes": {
                "type": "html_table",
                "table_xpath": "//table[contains(@class,'tn')]",
                "field_map": {
                    0: "ip",
                    1: "name",
                    2: "router_port",
                    3: "directory_port",
                    4: "flags",
                    5: "uptime",
                    6: "version",
                    7: "contactinfo",
                },
                "table_name": "tor_list_new",
                "target_keys": ["ip", "name", "flags", "version"],
            },

            # ====== tor-stats.darklab.sh ======
            "tor-stats.darklab.sh": {
                "type": "detail_page_list",
                "list_xpath": "//table[@class='table table-condensed']/tbody/tr/td[2]/a[1]/@href",
                "detail_field_map": {
                    "nickname": "//th[contains(text(),'Nickname')]/following-sibling::td[1]/text()",
                    "or_address": "//th[contains(text(),'OR Address')]/following-sibling::td[1]/text()",
                    "fingerprint": "//th[contains(text(),'Fingerprint')]/following-sibling::td[1]/text()",
                    "country": "//th[contains(text(),'Country')]/following-sibling::td[1]/text()",
                    "as_name": "//th[contains(text(),'AS Name')]/following-sibling::td[1]/text()",
                    "first_seen": "//th[contains(text(),'First Seen')]/following-sibling::td[1]/text()",
                    "last_restarted": "//th[contains(text(),'Last Restarted')]/following-sibling::td[1]/text()",
                    "platform": "//th[contains(text(),'Platform')]/following-sibling::td[1]/text()",
                },
                "table_name": "tor_stats",
                "target_keys": ["nickname", "or_address", "fingerprint", "country", "as_name", "first_seen"],
            },

            # ====== nusenu.github.io ======
            "nusenu.github.io": {
                "type": "html_table",
                "table_xpath": "//table[contains(@class,'table-condensed')]",
                "row_offset": 2,
                "field_map": {
                    1: "nikeName",
                    2: "Contact",
                    3: "bandWidth",
                    4: "ip_address",
                    5: "as_name",
                    8: "first_seen",
                },
                "table_name": "data_nusenu",
                "target_keys": ["nikeName", "Contact", "ip_address", "as_name", "first_seen"],
            },

            # ====== cxsecurity.com ======
            "cxsecurity.com": {
                "type": "detail_page",
                "field_map": {
                    "risk": "//th[contains(text(),'Risk')]/following-sibling::td[1]/text()",
                    "local": "//th[contains(text(),'Local')]/following-sibling::td[1]/text()",
                    "remote": "//th[contains(text(),'Remote')]/following-sibling::td[1]/text()",
                    "cve": "//th[contains(text(),'CVE')]/following-sibling::td[1]//text()",
                    "cwe": "//th[contains(text(),'CWE')]/following-sibling::td[1]//text()",
                    "add_date": "//th[contains(text(),'Date')]/following-sibling::td[1]/text()",
                    "credit": "//th[contains(text(),'Credit')]/following-sibling::td[1]/text()",
                    "title": "//h1[contains(@class,'title')]/text() | //h1/text()",
                    "payload": "//div[@class='well']//pre/text() | //div[contains(@class,'code')]/pre/text()",
                },
                "table_name": "origin_cxsecurity_new",
                "target_keys": ["id", "title", "risk", "cve", "cwe", "payload"],
            },

            # ====== exploit-db ======
            "exploit-db.com": {
                "type": "detail_page",
                "field_map": {
                    "edb_id": "//th[contains(text(),'EDB-ID')]/following-sibling::td[1]/text()",
                    "title": "//h1/text() | //title/text()",
                    "author": "//th[contains(text(),'Author')]/following-sibling::td[1]//text()",
                    "published": "//th[contains(text(),'Published')]/following-sibling::td[1]/text()",
                    "cve": "//th[contains(text(),'CVE')]/following-sibling::td[1]//text()",
                    "type_t": "//th[contains(text(),'Type')]/following-sibling::td[1]//text()",
                    "platform": "//th[contains(text(),'Platform')]/following-sibling::td[1]//text()",
                    "vulnerable_app": "//th[contains(text(),'Vulnerable App')]/following-sibling::td[1]//text()",
                    "container": "//div[contains(@class,'code')]/pre/text() | //code/text()",
                },
                "table_name": "origin_exploitdb",
                "target_keys": ["edb_id", "title", "author", "published", "cve", "type_t", "platform"],
            },

            # ====== labs.inquest.net ======
            "labs.inquest.net/api/repdb": {
                "type": "json_api",
                "json_path": "$.data[*]",
                "field_map": {
                    "created_date": "created_date",
                    "data": "data",
                    "data_type": "data_type",
                    "derived": "derived",
                    "derived_type": "derived_type",
                    "source": "source",
                    "source_url": "source_url",
                },
                "table_name": "aggregate_reputation_db",
                "target_keys": ["data", "data_type", "derived", "source"],
            },

            # ====== criminalip.io ======
            "criminalip.io": {
                "type": "json_api",
                "json_path": "$.results[*]",
                "field_map": {
                    "ip_address": "ip",
                    "inbound_score": "inbound_score",
                    "outbound_score": "outbound_score",
                    "country": "country_code",
                    "port": "port",
                },
                "table_name": "origin_crimin",
                "target_keys": ["ip_address", "inbound_score", "country"],
            },

            # ====== badip.com ======
            "badip.com": {
                "type": "html_table",
                "table_xpath": "//div[@class='pc-main']//tbody",
                "field_map": {
                    0: "ip",
                    1: "land_capture",
                    2: "first_capture_time",
                    3: "last_capture_time",
                    4: "number_attacks",
                    5: "bait",
                    6: "place_attribution",
                },
                "table_name": "origin_badip",
                "target_keys": ["ip", "first_capture_time", "last_capture_time", "number_attacks"],
            },

            # ====== proxy-list.download ======
            "proxy-list.download": {
                "type": "text_api",
                "field_map": {
                    "data_type": None,  # 从URL参数推断
                    "ip": r"^(\d+\.\d+\.\d+\.\d+):\d+",
                    "port": r":(\d+)",
                },
                "table_name": "origin_proxy_list",
                "target_keys": ["ip", "port"],
            },

            # ====== abuseipdb.com ======
            "abuseipdb.com": {
                "type": "detail_page",
                "field_map": {
                    "ip": "//th[contains(text(),'IP')]/following-sibling::td//text()",
                    "country": "//th[contains(text(),'Country')]/following-sibling::td//text()",
                    "categories": "//th[contains(text(),'Category')]/following-sibling::td//text()",
                },
                "table_name": "abuseipdb_new_ip",
                "target_keys": ["ip", "country", "categories"],
            },

            # ====== aa419 ======
            "aa419.org": {
                "type": "key_value_table",
                "field_map": {
                    "Id": "//th[contains(text(),'Id')]/following-sibling::td[1]/text()",
                    "Url": "//th[contains(text(),'Url')]/following-sibling::td[1]/a/text()",
                    "Domain": "//th[contains(text(),'Domain')]/following-sibling::td[1]/text()",
                    "Site_Name": "//th[contains(text(),'Site Name')]/following-sibling::td[1]/text()",
                    "Scam_Type": "//th[contains(text(),'Scam Type')]/following-sibling::td[1]/text()",
                    "SiteIP": "//th[contains(text(),'SiteIP')]/following-sibling::td[1]/text()",
                    "Date_Added": "//th[contains(text(),'Date Added')]/following-sibling::td[1]/text()",
                    "Registrar": "//th[contains(text(),'Registrar')]/following-sibling::td[1]/text()",
                    "Project": "//th[contains(text(),'Project')]/following-sibling::td[1]/text()",
                },
                "table_name": "origin_dbaa419_new",
                "target_keys": ["Id", "Url", "Domain", "SiteIP", "Scam_Type"],
            },

            # ====== phishtank ======
            "phishtank.com": {
                "type": "html_table",
                "table_xpath": "//table[contains(@class,'data')]//tbody",
                "field_map": {
                    0: "service_id",
                    1: "phish_url",
                    2: "submitted",
                    3: "valid",
                    4: "online",
                    5: "network",
                },
                "table_name": "origin_phish_tank_new",
                "target_keys": ["phish_url", "phish_ip", "valid", "online"],
            },

            # ====== beian88 ======
            "beian88.com": {
                "type": "html_table",
                "table_xpath": "//table//tbody",
                "field_map": {
                    0: "href",
                    1: "icp_type",
                    2: "entity_name",
                    3: "entity_type",
                    4: "license",
                    5: "item_name",
                    6: "audit_date",
                },
                "table_name": "beian_db",
                "target_keys": ["license", "entity_name", "icp_type"],
            },

            # ====== nvd.nist.gov ======
            "nvd.nist.gov": {
                "type": "list_page",
                "field_map": {
                    "title": "//title/text()",
                    "content": "//div[@id='content']//p/text()",
                },
                "table_name": "origin_cnnvd_vulner_new",
                "target_keys": ["title"],
            },

            # ====== cnvd.org.cn ======
            "cnvd.org.cn": {
                "type": "list_page",
                "field_map": {
                    "title": "//title/text()",
                    "content": "//div[contains(@class,'content')]//text()",
                },
                "table_name": "cntd_cnvd",
                "target_keys": ["title"],
            },

            # ====== dns.pl 删除域名列表 (TXT) ======
            "dns.pl/deleted_domains": {
                "type": "text_api",
                "field_map": {
                    "domain": r"^[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-z]{2,}$",
                },
                "table_name": None,
                "txt_path": "/tmp/threat_data/download_domain",
                "target_keys": ["domain"],
            },

            # ====== hax.or.id 网页篡改 ======
            "hax.or.id": {
                "type": "html_table",
                "table_xpath": "(//table)[2]",
                "row_offset": 2,
                "field_map": {
                    0: "date",
                    1: "attacker",
                    2: "team",
                    3: "home_defacement",
                    4: "mass_defacement",
                    5: "redefacemen",
                    6: "saved_on",
                    7: "web_ip",
                    8: "url",
                    9: "os",
                },
                "table_name": "data_hax",
                "target_keys": ["url", "date", "attacker", "os", "team"],
            },
        }

    def find_rule(self, url: str) -> Optional[Dict]:
        """根据URL找到匹配的提取规则"""
        url_lower = url.lower()
        for site_pattern, rule in self._site_rules.items():
            if site_pattern in url_lower:
                return rule
        return None

    def extract(self, html_text: str, url: str, page_title: str = "") -> Dict[str, Any]:
        """
        从HTML中精确提取字段
        
        流程：
        1. 尝试匹配已知网站规则（精确XPath提取）
        2. 匹配不上则用通用提取（智能推断）
        """
        rule = self.find_rule(url)
        if rule:
            return self._extract_with_rule(html_text, url, rule)
        return self._generic_extract(html_text, url, page_title)

    def _extract_with_rule(self, html_text: str, url: str, rule: Dict) -> Dict[str, Any]:
        """使用精确XPath规则提取"""
        result = {"_extraction_type": "exact", "_url": url}
        # 告知调用方这个站点应该存到哪个表/路径
        table_name = rule.get("table_name", "")
        if table_name:
            result["_table"] = table_name
        txt_path = rule.get("txt_path", "")
        if txt_path:
            result["_txt_path"] = txt_path
        try:
            tree = etree.HTML(html_text)
            if tree is None:
                return result

            rule_type = rule.get("type", "")

            if rule_type == "key_value_table":
                # key-value 对提取（适用于详情页）
                for db_field, xpath in rule["field_map"].items():
                    try:
                        elements = tree.xpath(xpath)
                        if elements:
                            val = ''.join(elements).strip()
                            if val:
                                result[db_field] = val
                    except Exception:
                        pass

            elif rule_type == "html_table":
                # HTML表格按列索引提取
                table_xpath = rule.get("table_xpath", "//table")
                tables = tree.xpath(table_xpath)
                if tables:
                    rows = tables[0].xpath(".//tr")
                    row_offset = rule.get("row_offset", 1)  # 默认跳过1行表头
                    records = []
                    for row in rows[row_offset:]:
                        cells = row.xpath("./td")
                        record = {}
                        for col_idx, db_field in rule["field_map"].items():
                            if col_idx < len(cells):
                                val = ''.join(cells[col_idx].xpath('.//text()')).strip()
                                if val:
                                    record[db_field] = val
                        if record:
                            records.append(record)
                    if records:
                        result["_records"] = records

            elif rule_type == "detail_page":
                # 详情页提取
                for db_field, xpath in rule["field_map"].items():
                    try:
                        elements = tree.xpath(xpath)
                        if elements:
                            val = ''.join(elements).strip()
                            if val:
                                result[db_field] = val
                    except Exception:
                        pass

            elif rule_type == "json_api":
                # JSON API提取
                try:
                    data = json.loads(html_text)
                    import jsonpath_ng.ext as jp
                    json_path = rule.get("json_path", "$[*]")
                    matches = jp.parse(json_path).find(data)
                    records = []
                    for match in matches[:100]:
                        item = match.value if isinstance(match.value, dict) else {}
                        record = {}
                        for db_field, json_key in rule["field_map"].items():
                            if json_key and json_key in item:
                                record[db_field] = item[json_key]
                        if record:
                            records.append(record)
                    if records:
                        result["_records"] = records
                except Exception:
                    # 如果jsonpath用不了，直接取原始json字段
                    try:
                        data = json.loads(html_text)
                        if isinstance(data, list):
                            records = []
                            for item in data[:100]:
                                record = {}
                                for db_field, json_key in rule["field_map"].items():
                                    if json_key and json_key in item:
                                        record[db_field] = item[json_key]
                                if record:
                                    records.append(record)
                            if records:
                                result["_records"] = records
                        elif isinstance(data, dict):
                            record = {}
                            for db_field, json_key in rule["field_map"].items():
                                if json_key and json_key in data:
                                    record[db_field] = data[json_key]
                            if record:
                                result["_records"] = [record]
                    except Exception:
                        result["raw_json"] = html_text[:2000]

            elif rule_type == "text_api":
                # 纯文本API（每行一个数据）
                lines = html_text.strip().split('\n')
                records = []
                for line in lines:
                    line = line.strip()
                    if not line:
                        continue
                    record = {}
                    for db_field, pattern in rule["field_map"].items():
                        if pattern is None:
                            # 从URL推断
                            record[db_field] = rule.get("inferred_type", "unknown")
                        elif pattern:
                            m = re.search(pattern, line)
                            if m:
                                record[db_field] = m.group(1)
                    if record:
                        # 确保ip和port都有
                        if "ip" in rule["target_keys"] and "ip" not in record:
                            # 尝试整行作为ip:port
                            parts = line.split(":")
                            if len(parts) >= 2:
                                record["ip"] = parts[0]
                                record["port"] = parts[1]
                        records.append(record)
                if records:
                    result["_records"] = records

            elif rule_type == "list_page":
                # 列表页/文章页
                for db_field, xpath in rule["field_map"].items():
                    try:
                        elements = tree.xpath(xpath)
                        if elements:
                            val = ''.join(elements).strip()
                            if val:
                                result[db_field] = val
                    except Exception:
                        pass

            # 提取页面标题（通用）
            if "title" not in result:
                titles = tree.xpath("//title/text()")
                if titles:
                    result["title"] = titles[0].strip()

            return result

        except Exception as e:
            result["_error"] = str(e)
            return result

    def _generic_extract(self, html_text: str, url: str, page_title: str) -> Dict[str, Any]:
        """通用提取：分析HTML结构，智能推断字段"""
        result = {"_extraction_type": "generic", "_url": url}
        try:
            tree = etree.HTML(html_text)
            if tree is None:
                return result

            # 提取标题
            titles = tree.xpath("//title/text()")
            result["title"] = titles[0].strip() if titles else page_title

            # 尝试找最大的数据表格
            tables = tree.xpath("//table")
            for table in tables:
                rows = table.xpath(".//tr")
                if len(rows) >= 3:  # 至少3行才视为数据表
                    headers = [''.join(h.xpath('.//text()')).strip().replace(' ', '_').replace('.', '')
                               for h in rows[0].xpath(".//th")]
                    if not headers:
                        headers = [f"col_{i}" for i in range(len(rows[1].xpath("./td")))] if len(rows) > 1 else []

                    records = []
                    for row in rows[1:]:
                        cells = row.xpath("./td")
                        if not cells:
                            continue
                        record = {}
                        for i, cell in enumerate(cells):
                            val = ''.join(cell.xpath('.//text()')).strip()
                            key = headers[i] if i < len(headers) else f"col_{i}"
                            if val:
                                record[key] = val
                        if record:
                            records.append(record)

                    if len(records) >= 3:
                        result["_records"] = records[:200]
                        break

            # 尝试提取IOC
            if "_records" not in result:
                iocs = self._extract_iocs(html_text)
                if iocs:
                    result.update(iocs)

            # 提取文章正文
            if "_records" not in result and "title" in result:
                for tag in ["//article", "//main", "//div[@class='content']", "//div[@id='content']"]:
                    articles = tree.xpath(tag)
                    if articles:
                        paras = articles[0].xpath(".//p/text() | .//div/text()")
                        content = '\n'.join(p.strip() for p in paras if p.strip())[:3000]
                        if content:
                            result["content"] = content
                        break

            return result

        except Exception as e:
            result["_error"] = str(e)
            return result

    def _extract_iocs(self, html_text: str) -> Dict:
        """从文本中提取IOC指标"""
        iocs = {}
        ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        domain_pattern = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|org|net|cn|ru|io|xyz|top|gov)\b')
        md5_pattern = re.compile(r'\b[a-fA-F0-9]{32}\b')
        sha256_pattern = re.compile(r'\b[a-fA-F0-9]{64}\b')

        ips = list(set(ip_pattern.findall(html_text)))
        domains = list(set(domain_pattern.findall(html_text)))
        md5s = list(set(md5_pattern.findall(html_text)))

        # 过滤常见IP
        ips = [ip for ip in ips if not ip.startswith(("10.", "172.", "192.168.", "127.", "0."))]
        # 过滤常见域名
        common_domains = {"example.com", "google.com", "facebook.com", "youtube.com"}
        domains = [d for d in domains if d not in common_domains and not d.startswith(("www.",))]

        if ips:
            iocs["ips"] = ips
        if domains:
            iocs["domains"] = domains
        if md5s:
            iocs["md5s"] = md5s

        return iocs


# ===== 全局提取器 =====
field_extractor = FieldExtractor()
