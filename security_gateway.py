#!/usr/bin/env python3
"""
FunASR 安全网关 - WebSocket 反向代理
拦截热词相关请求，进行安全过滤
"""

import asyncio
import json
import logging
import re
import websockets
from datetime import datetime
from typing import Dict, Any, Tuple, Optional

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('security_gateway.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

LISTEN_HOST = '0.0.0.0'
LISTEN_PORT = 8080
FUNASR_HOST = '127.0.0.1'
FUNASR_PORT = 10095

MAX_HOTWORD_LENGTH = 50
MAX_WEIGHT = 100
MIN_WEIGHT = 1
DANGEROUS_PATTERNS = [
    re.compile(r'<script.*?>.*?</script>', re.IGNORECASE | re.DOTALL),
    re.compile(r'javascript:', re.IGNORECASE),
    re.compile(r'on\w+=', re.IGNORECASE),
    re.compile(r'eval\s*\(', re.IGNORECASE),
    re.compile(r'exec\s*\(', re.IGNORECASE),
]


class SecurityFilter:
    """热词安全过滤器"""
    
    @staticmethod
    def sanitize_html(text: str) -> str:
        """移除 HTML 标签"""
        text = re.sub(r'<[^>]+>', '', text)
        for pattern in DANGEROUS_PATTERNS:
            text = pattern.sub('', text)
        return text
    
    @staticmethod
    def truncate_length(text: str, max_length: int) -> str:
        """截断长度"""
        if len(text) > max_length:
            truncated = text[:max_length]
            logger.warning(f"热词被截断: 原始长度={len(text)}, 截断后={max_length}")
            return truncated
        return text
    
    @staticmethod
    def clamp_weight(weight: Any, min_val: int, max_val: int) -> int:
        """限制权重范围"""
        try:
            w = int(weight)
            if w > max_val:
                logger.warning(f"权重被截断: 原始值={w}, 最大值={max_val}")
                return max_val
            if w < min_val:
                logger.warning(f"权重被调整: 原始值={w}, 最小值={min_val}")
                return min_val
            return w
        except (ValueError, TypeError):
            logger.warning(f"无效权重: {weight}, 使用默认值 10")
            return 10
    
    @classmethod
    def filter_hotwords(cls, hotwords_json: str) -> Tuple[bool, str, Dict[str, Any]]:
        """
        过滤热词
        返回: (是否拒绝, 原因, 过滤后的热词字典)
        """
        original_hotwords = {}
        filtered_hotwords = {}
        issues = []
        
        try:
            if hotwords_json.startswith('"') and hotwords_json.endswith('"'):
                hotwords_json = hotwords_json[1:-1].replace('\\"', '"')
            
            original_hotwords = json.loads(hotwords_json)
            logger.info(f"原始热词: {original_hotwords}")
            
            if not isinstance(original_hotwords, dict):
                issues.append("热词格式错误，应为字典类型")
                return True, "热词格式错误", {}
            
            for word, weight in original_hotwords.items():
                filtered_word = cls.sanitize_html(word)
                if filtered_word != word:
                    issues.append(f"热词包含危险HTML内容: {repr(word)[:50]}")
                
                filtered_word = cls.truncate_length(filtered_word, MAX_HOTWORD_LENGTH)
                
                if not filtered_word.strip():
                    issues.append(f"热词为空或过滤后为空: {repr(word)}")
                    continue
                
                filtered_weight = cls.clamp_weight(weight, MIN_WEIGHT, MAX_WEIGHT)
                
                filtered_hotwords[filtered_word] = filtered_weight
            
            if len(original_hotwords) > 0 and len(filtered_hotwords) == 0:
                return True, "所有热词均被过滤，拒绝请求", {}
            
            if issues:
                logger.warning(f"热词过滤发现问题: {issues}")
            
            return False, "", filtered_hotwords
            
        except json.JSONDecodeError as e:
            logger.error(f"热词 JSON 解析失败: {e}")
            return True, f"热词格式解析错误: {str(e)}", {}
        except Exception as e:
            logger.error(f"热词过滤异常: {e}")
            return True, f"热词处理异常: {str(e)}", {}


class SecurityGateway:
    """安全网关主类"""
    
    def __init__(self):
        self.filter = SecurityFilter()
        self.blocked_requests = []
        self.allowed_requests = []
    
    def log_blocked(self, client_addr: str, reason: str, hotwords: str):
        """记录被拦截的请求"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "client": client_addr,
            "type": "BLOCKED",
            "reason": reason,
            "hotwords": hotwords[:200] if hotwords else None
        }
        self.blocked_requests.append(log_entry)
        logger.warning(f"[BLOCKED] {client_addr} - {reason}")
    
    def log_allowed(self, client_addr: str, original: str, filtered: Dict):
        """记录被允许的请求"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "client": client_addr,
            "type": "ALLOWED",
            "original_preview": original[:100] if original else None,
            "filtered": filtered
        }
        self.allowed_requests.append(log_entry)
        logger.info(f"[ALLOWED] {client_addr} - 过滤后热词: {filtered}")
    
    async def handle_websocket(self, websocket, path):
        """处理 WebSocket 连接"""
        client_addr = f"{websocket.remote_address[0]}:{websocket.remote_address[1]}"
        logger.info(f"新连接来自: {client_addr}")
        
        try:
            async with websockets.connect(
                f"ws://{FUNASR_HOST}:{FUNASR_PORT}"
            ) as funasr_ws:
                
                async def forward_to_funasr():
                    """将客户端消息转发到 FunASR"""
                    async for message in websocket:
                        try:
                            if isinstance(message, str):
                                data = json.loads(message)
                                
                                if "hotwords" in data:
                                    hotwords = data["hotwords"]
                                    logger.info(f"收到热词请求: {hotwords[:200] if hotwords else 'None'}")
                                    
                                    rejected, reason, filtered = self.filter.filter_hotwords(hotwords)
                                    
                                    if rejected:
                                        self.log_blocked(client_addr, reason, hotwords)
                                        error_response = {
                                            "error": "Security policy violation",
                                            "reason": reason,
                                            "code": 400
                                        }
                                        await websocket.send(json.dumps(error_response, ensure_ascii=False))
                                        await websocket.close(code=1008, reason=reason)
                                        return
                                    else:
                                        self.log_allowed(client_addr, hotwords, filtered)
                                        data["hotwords"] = json.dumps(filtered, ensure_ascii=False)
                                
                                modified_message = json.dumps(data, ensure_ascii=False)
                                await funasr_ws.send(modified_message)
                            else:
                                await funasr_ws.send(message)
                        except json.JSONDecodeError:
                            await funasr_ws.send(message)
                        except Exception as e:
                            logger.error(f"转发消息到 FunASR 时出错: {e}")
                
                async def forward_to_client():
                    """将 FunASR 响应转发到客户端"""
                    async for message in funasr_ws:
                        try:
                            await websocket.send(message)
                        except Exception as e:
                            logger.error(f"转发消息到客户端时出错: {e}")
                
                await asyncio.gather(
                    forward_to_funasr(),
                    forward_to_client()
                )
                
        except websockets.exceptions.ConnectionClosed:
            logger.info(f"连接关闭: {client_addr}")
        except Exception as e:
            logger.error(f"处理连接时出错: {e}")
    
    async def start(self):
        """启动安全网关"""
        logger.info(f"安全网关启动于 ws://{LISTEN_HOST}:{LISTEN_PORT}")
        logger.info(f"转发到 FunASR: ws://{FUNASR_HOST}:{FUNASR_PORT}")
        logger.info(f"安全策略:")
        logger.info(f"  - 最大热词长度: {MAX_HOTWORD_LENGTH}")
        logger.info(f"  - 权重范围: {MIN_WEIGHT} - {MAX_WEIGHT}")
        logger.info(f"  - HTML/XSS 过滤: 启用")
        
        async with websockets.serve(
            self.handle_websocket,
            LISTEN_HOST,
            LISTEN_PORT
        ):
            await asyncio.Future()


def main():
    gateway = SecurityGateway()
    try:
        asyncio.run(gateway.start())
    except KeyboardInterrupt:
        logger.info("安全网关已停止")


if __name__ == "__main__":
    main()
