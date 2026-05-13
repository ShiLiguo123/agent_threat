"""
agent_threat - 威胁情报智能爬虫
===============================
独立于 agent_my 的威胁情报爬取引擎

使用方式:
  python3 -m agent_threat              # 运行所有爬虫
  python3 -m agent_threat SSLBL        # 运行指定爬虫
  python3 -c "from agent_threat.threat_crawler_v3 import *; run_all()"

架构文档: /home/shi/agent_threat/ARCHITECTURE.md
"""

if __name__ == "__main__":
    import sys, warnings
    warnings.filterwarnings("ignore")
    
    from agent_threat.threat_crawler_v3 import run_all
    
    names = sys.argv[1:] if len(sys.argv) > 1 else None
    run_all(names, limit=3)
