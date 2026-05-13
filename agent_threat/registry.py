"""
agent_threat 工具注册系统
=========================
独立于 agent_my 的工具注册中心
"""

from typing import Any, Callable, Dict, List, Optional


class ToolParameter:
    def __init__(self, name: str, type: str = "string", description: str = "", required: bool = True):
        self.name = name
        self.type = type
        self.description = description
        self.required = required


class ToolDefinition:
    def __init__(self, name: str, description: str, handler: Callable, parameters: List[ToolParameter] = None):
        self.name = name
        self.description = description
        self.parameters = parameters or []
        self.handler = handler

    def to_openai_tool(self) -> dict:
        properties = {}
        required = []
        for p in self.parameters:
            properties[p.name] = {"type": p.type, "description": p.description}
            if p.required:
                required.append(p.name)
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {"type": "object", "properties": properties, "required": required},
            },
        }

    def execute(self, **kwargs) -> str:
        return str(self.handler(**kwargs)) if self.handler else "未实现"


tools_registry: Dict[str, ToolDefinition] = {}


def register_tool(name: str, description: str, handler: Callable, parameters: List[ToolParameter] = None):
    tools_registry[name] = ToolDefinition(name=name, description=description, handler=handler, parameters=parameters)


def get_tools() -> List[ToolDefinition]:
    return list(tools_registry.values())


def to_openai_tools() -> List[dict]:
    return [t.to_openai_tool() for t in tools_registry.values()]
