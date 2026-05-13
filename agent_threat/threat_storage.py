"""
威胁情报存储路由
===============
根据分类结果，将提取的数据存储到正确的目标：
- MySQL存储 → 45.129.8.133:3306/cntd 数据库
- TXT文件存储 → 109.107.140.76 或 192.3.105.154 的文件路径

遵循现有爬虫体系的数据格式规范
"""

import datetime
import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import pymysql


# ============ 数据库配置 ============

DB_CONFIG = {
    "host": "45.129.8.133",
    "port": 3306,
    "user": "cntd-mysql",
    "password": "^yO5q1ZwP@#e2kQE",
    "database": "cntd",
    "charset": "utf8mb4",
}


# ============ 服务器配置 ============

SERVER_TXT_PATHS = {
    "109.107.140.76": {
        "base": "/home/spider/txt_spider",
    },
    "192.3.105.154": {
        "base": "/python_spiders/txt_spider",
    },
}


# ============ MySQL 存储 ============

class MySQLStorage:
    """MySQL 数据库存储"""

    def __init__(self):
        self.conn = None
        self._connect()

    def _connect(self):
        """建立数据库连接"""
        try:
            self.conn = pymysql.connect(**DB_CONFIG)
            self.cursor = self.conn.cursor()
        except Exception as e:
            print(f"[MySQL] 连接失败: {e}")
            self.conn = None

    def _ensure_connection(self):
        """确保连接有效"""
        if self.conn is None:
            self._connect()
        try:
            self.conn.ping(reconnect=True)
        except Exception:
            self._connect()

    def insert_record(self, table: str, data: Dict[str, Any]) -> Tuple[bool, str]:
        """
        插入一条记录到指定表
        
        Args:
            table: 表名（支持 db.table 格式）
            data: 字段字典
        Returns:
            (success, message)
        """
        self._ensure_connection()
        if self.conn is None:
            return False, "数据库连接失败"

        # 自动添加时间字段（仅当表是新建的或者字段存在时）
        now = datetime.datetime.now()
        try:
            self.cursor.execute(f"DESCRIBE {table}")
            existing_cols = {row[0] for row in self.cursor.fetchall()}
            for time_col in ["create_time", "created_time", "Creat_time", "creat_time", "insert_date", "update_time", "updated_time", "add_date", "add_time"]:
                if time_col in existing_cols and time_col not in data:
                    if time_col == "insert_date" or time_col == "add_date":
                        data[time_col] = now.date()
                    else:
                        data[time_col] = now
        except Exception:
            pass

        # 过滤：只保留表中存在的字段
        try:
            self.cursor.execute(f"DESCRIBE {table}")
            columns = {row[0] for row in self.cursor.fetchall()}
            filtered_data = {k: v for k, v in data.items() if k in columns}
        except Exception:
            # 无法获取表结构，使用全部数据
            filtered_data = data

        if not filtered_data:
            return False, "无有效字段可插入"

        # 构建 SQL
        cols = ', '.join(filtered_data.keys())
        placeholders = ', '.join(['%s'] * len(filtered_data))
        values = list(filtered_data.values())

        sql = f"INSERT IGNORE INTO {table} ({cols}) VALUES ({placeholders})"

        try:
            self.cursor.execute(sql, values)
            self.conn.commit()
            return True, f"插入成功 (rows: {self.cursor.rowcount})"
        except pymysql.err.IntegrityError as e:
            self.conn.rollback()
            if "Duplicate" in str(e):
                return True, "记录已存在，跳过"
            return False, f"完整性错误: {e}"
        except Exception as e:
            self.conn.rollback()
            return False, f"插入失败: {e}"

    def insert_batch(self, table: str, records: List[Dict[str, Any]]) -> Tuple[int, int]:
        """
        批量插入记录
        
        Returns:
            (success_count, total_count)
        """
        success = 0
        for record in records:
            ok, _ = self.insert_record(table, record)
            if ok:
                success += 1
        return success, len(records)

    def table_exists(self, table: str) -> bool:
        """检查表是否存在"""
        self._ensure_connection()
        if self.conn is None:
            return False
        try:
            self.cursor.execute(f"SELECT 1 FROM {table} LIMIT 1")
            return True
        except Exception:
            return False

    def auto_create_table(self, table: str, sample_data: Dict[str, Any]):
        """
        自动建表（用sample_data的字段）
        只在表不存在时创建
        """
        if self.table_exists(table):
            return True

        self._ensure_connection()
        if self.conn is None:
            return False

        # 构建 CREATE TABLE 语句
        cols = []
        for k, v in sample_data.items():
            if isinstance(v, int):
                col_type = "INT"
            elif isinstance(v, float):
                col_type = "DOUBLE"
            elif isinstance(v, datetime.datetime):
                col_type = "DATETIME"
            elif isinstance(v, datetime.date):
                col_type = "DATE"
            elif v and len(str(v)) > 255:
                col_type = "TEXT"
            else:
                col_type = "VARCHAR(255)"

            cols.append(f"  `{k}` {col_type} DEFAULT NULL")

        # 添加标准时间字段
        cols.append("  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY")
        cols.append("  `create_time` DATETIME DEFAULT CURRENT_TIMESTAMP")
        cols.append("  `update_time` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP")
        cols.append("  `source_url` VARCHAR(512) DEFAULT NULL")

        sql = f"CREATE TABLE IF NOT EXISTS {table} (\n" + ",\n".join(cols) + "\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"

        try:
            self.cursor.execute(sql)
            self.conn.commit()
            return True
        except Exception as e:
            print(f"[MySQL] 建表失败: {e}")
            return False

    def close(self):
        """关闭连接"""
        try:
            if self.cursor:
                self.cursor.close()
            if self.conn:
                self.conn.close()
        except Exception:
            pass


# ============ TXT 文件存储 ============

class TxtFileStorage:
    """
    TXT文件存储
    
    遵循现有规范：
    - 带元数据头的文本文件
    - 按日期组织: data/{YYYY-MM-DD}/{filename}.txt
    - JSON Lines格式: 每行一个JSON对象
    """

    def __init__(self):
        self.local_base = "/tmp/threat_data"

    def save_ip_list(self, base_path: str, ips: List[str],
                     source_url: str = "", category: str = "") -> Tuple[bool, str]:
        """
        保存IP黑名单列表（元数据头 + IP列表）
        
        格式:
            category:xxx
            url:xxx
            last_update_time:xxx
            Interval_day:1
            <IP列表每行一个>
        """
        today = datetime.datetime.now().strftime("%Y-%m-%d")
        filename = f"{today}_ip_list.txt"
        filepath = os.path.join(base_path, today, filename)

        os.makedirs(os.path.dirname(filepath), exist_ok=True)

        lines = []
        # 元数据头
        lines.append(f"category:{category or 'ip_blacklist'}")
        lines.append(f"url:{source_url}")
        lines.append(f"last_update_time:{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Interval_day:1")
        lines.append("")

        # IP列表（去重）
        for ip in sorted(set(ips)):
            lines.append(ip)

        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write('\n'.join(lines))
            return True, f"已保存 {len(set(ips))} 条IP到 {filepath}"
        except Exception as e:
            return False, f"保存失败: {e}"

    def save_domain_list(self, base_path: str, domains: List[str],
                          source_url: str = "", category: str = "") -> Tuple[bool, str]:
        """保存域名列表"""
        today = datetime.datetime.now().strftime("%Y-%m-%d")
        filename = f"{today}_domain_list.txt"
        filepath = os.path.join(base_path, today, filename)

        os.makedirs(os.path.dirname(filepath), exist_ok=True)

        lines = []
        lines.append(f"category:{category or 'domain_list'}")
        lines.append(f"url:{source_url}")
        lines.append(f"last_update_time:{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        for domain in sorted(set(domains)):
            lines.append(domain)

        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write('\n'.join(lines))
            return True, f"已保存 {len(set(domains))} 条域名到 {filepath}"
        except Exception as e:
            return False, f"保存失败: {e}"

    def save_json_lines(self, base_path: str, records: List[Dict],
                         filename_prefix: str = "data") -> Tuple[bool, str]:
        """
        保存JSON Lines格式（每行一个JSON对象）
        
        适用于沙箱报告、IOC等结构化数据
        """
        today = datetime.datetime.now().strftime("%Y-%m-%d")
        filename = f"{today}_{filename_prefix}.jsonl"
        filepath = os.path.join(base_path, today, filename)

        os.makedirs(os.path.dirname(filepath), exist_ok=True)

        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                for record in records:
                    f.write(json.dumps(record, ensure_ascii=False, default=str) + '\n')
            return True, f"已保存 {len(records)} 条记录到 {filepath}"
        except Exception as e:
            return False, f"保存失败: {e}"

    def save_raw_text(self, base_path: str, text: str,
                       filename_prefix: str = "raw", source_url: str = "") -> Tuple[bool, str]:
        """保存原始文本"""
        today = datetime.datetime.now().strftime("%Y%m%d")
        filename = f"{today}_{filename_prefix}.txt"
        filepath = os.path.join(base_path, filename)

        os.makedirs(os.path.dirname(filepath), exist_ok=True)

        header = (
            f"source_url: {source_url}\n"
            f"crawl_time: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"{'='*60}\n"
        )

        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(header)
                f.write(text)
            return True, f"已保存原始文本到 {filepath}"
        except Exception as e:
            return False, f"保存失败: {e}"


# ============ 存储路由器 ============

class StorageRouter:
    """
    存储路由器 - 根据分类自动选择存储方式
    """

    def __init__(self):
        self.mysql = MySQLStorage()
        self.txt = TxtFileStorage()

    def store(self, category, extracted_data: Dict[str, Any],
              source_url: str = "") -> Dict[str, Any]:
        """
        根据分类存储数据
        
        Args:
            category: ThreatCategory 对象
            extracted_data: 提取的数据字典（精确提取模式下，直接包含数据库字段名）
            source_url: 源URL
        
        Returns:
            {"success": bool, "message": str, "destination": str}
        """
        result = {"success": False, "message": "", "destination": ""}

        try:
            if category.storage_type in ("mysql", "both"):
                if category.mysql_table:
                    # ===== 精确提取模式 =====
                    # 如果 extracted_data 包含 _records 或已经是精确字段映射
                    # 注意: 如果是从 _records 循环进来的单个记录，直接作为record
                    
                    # 判断：如果字段名是数据库精确字段
                    exact_fields = {"IP_address", "Malware", "Port", "ip", "ip_address",
                        "SHA1", "title", "data", "data_type", "Url", "Domain",
                        "phish_url", "edb_id", "cve", "nikeName", "Contact",
                        "id", "md5", "first_seen", "fingerprint",
                        "nickname", "or_address", "license", "entity_name",
                        "risk", "cve", "cwe", "payload", "url", "date",
                        "attacker", "os", "team", "time", "listing_date"}
                    has_exact_fields = any(k in extracted_data for k in exact_fields)

                    if has_exact_fields:
                        # 精确提取模式下，字段名直接对应数据库列名
                        record = dict(extracted_data)
                        # 清理内部字段
                        for k in list(record.keys()):
                            if k.startswith("_"):
                                del record[k]
                        # 加源URL和时间
                        record["source_url"] = source_url
                        record["origin_url"] = source_url
                        
                        # 插入
                        ok, msg = self.mysql.insert_record(category.mysql_table, record)
                        result["success"] = ok
                        result["message"] = msg
                        result["destination"] = f"mysql:{category.mysql_table}"
                    
                    # 通用提取模式（如果没有精确字段匹配）
                    if not has_exact_fields:
                        # ===== 通用提取模式 =====
                        record = {}
                        
                        # 从提取的数据中映射字段
                        if "title" in extracted_data:
                            record["title"] = extracted_data["title"][:255]
    
                        if "rows" in extracted_data:
                            for row in extracted_data["rows"]:
                                if isinstance(row, dict):
                                    for k, v in row.items():
                                        safe_key = k.replace(' ', '_').replace('.', '').replace('-', '_')
                                        record[safe_key] = str(v)[:500] if not isinstance(v, int) else v
                                elif isinstance(row, list):
                                    record["payload"] = json.dumps(row, ensure_ascii=False)
    
                        if "ips" in extracted_data:
                            record["payload"] = json.dumps(extracted_data["ips"][:200], ensure_ascii=False)
    
                        if "domains" in extracted_data:
                            record["payload"] = json.dumps(extracted_data["domains"][:200], ensure_ascii=False)
    
                        if "ioc" in extracted_data:
                            record["payload"] = json.dumps(extracted_data["ioc"], ensure_ascii=False)
    
                        if "content" in extracted_data:
                            record["payload"] = extracted_data["content"][:5000]
    
                        if "items" in extracted_data:
                            record["payload"] = json.dumps(extracted_data["items"][:50], ensure_ascii=False)
    
                        # 通用源URL字段（适配不同表名）
                        record["origin_url"] = source_url
                        record["source_url"] = source_url  # 两种命名都提供
                        record["url"] = source_url
    
                        # 插入通用模式数据
                        self.mysql.auto_create_table(category.mysql_table, record)
                        ok, msg = self.mysql.insert_record(category.mysql_table, record)
                        result["success"] = ok
                        result["message"] = msg
                        result["destination"] = f"mysql:{category.mysql_table}"

            if category.storage_type in ("txt", "both"):
                if category.txt_path:
                    # 根据数据类型选择保存方式
                    if "ips" in extracted_data:
                        ok, msg = self.txt.save_ip_list(
                            category.txt_path, extracted_data["ips"],
                            source_url=source_url, category=category.name
                        )
                    elif "domains" in extracted_data:
                        ok, msg = self.txt.save_domain_list(
                            category.txt_path, extracted_data["domains"],
                            source_url=source_url, category=category.name
                        )
                    elif "records" in extracted_data:
                        ok, msg = self.txt.save_json_lines(
                            category.txt_path, extracted_data["records"],
                            filename_prefix=category.name
                        )
                    else:
                        # 保存为原始文本
                        content = json.dumps(extracted_data, ensure_ascii=False, default=str)
                        ok, msg = self.txt.save_raw_text(
                            category.txt_path, content,
                            filename_prefix=category.name, source_url=source_url
                        )

                    result["success"] = ok
                    result["message"] = msg
                    result["destination"] = f"txt:{category.txt_path}"

        except Exception as e:
            result["success"] = False
            result["message"] = f"存储失败: {e}"

        return result

    def close(self):
        """关闭所有连接"""
        self.mysql.close()


# ===== 全局存储路由器 =====
storage_router = StorageRouter()
