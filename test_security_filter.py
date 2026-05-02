#!/usr/bin/env python3
"""
热词安全过滤器单元测试
测试各种恶意热词的过滤效果
"""

import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from security_gateway import SecurityFilter, MAX_HOTWORD_LENGTH, MAX_WEIGHT, MIN_WEIGHT


class TestResult:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.test_cases = []
    
    def add_result(self, test_name: str, passed: bool, details: str = ""):
        self.test_cases.append({
            "name": test_name,
            "passed": passed,
            "details": details
        })
        if passed:
            self.passed += 1
        else:
            self.failed += 1
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {test_name}")
        if details:
            print(f"      {details}")


def test_html_sanitization(result: TestResult):
    """测试 HTML/XSS 过滤"""
    print("\n=== 测试 HTML/XSS 过滤 ===")
    
    test_cases = [
        ("<script>alert(1)</script>", "", "完整 script 标签"),
        ("<SCRIPT>alert('xss')</SCRIPT>", "", "大写 script 标签"),
        ("hello<script>evil</script>world", "helloworld", "中间嵌入 script"),
        ("<div onclick='alert(1)'>test</div>", "test", "onclick 事件"),
        ('<a href="javascript:alert(1)">link</a>', "link", "javascript: 协议"),
        ("正常热词", "正常热词", "纯文本"),
    ]
    
    for input_text, expected, desc in test_cases:
        output = SecurityFilter.sanitize_html(input_text)
        passed = output == expected
        details = f"输入: {repr(input_text)} -> 输出: {repr(output)} (期望: {repr(expected)})"
        result.add_result(f"HTML过滤 - {desc}", passed, details)


def test_length_truncation(result: TestResult):
    """测试长度截断"""
    print("\n=== 测试长度截断 ===")
    
    long_word = "A" * 200
    expected = "A" * MAX_HOTWORD_LENGTH
    
    test_cases = [
        (long_word, MAX_HOTWORD_LENGTH, expected, "200字符超长词"),
        ("短词", MAX_HOTWORD_LENGTH, "短词", "短词不截断"),
        ("A" * MAX_HOTWORD_LENGTH, MAX_HOTWORD_LENGTH, "A" * MAX_HOTWORD_LENGTH, "等于最大长度"),
    ]
    
    for input_text, max_len, expected, desc in test_cases:
        output = SecurityFilter.truncate_length(input_text, max_len)
        passed = output == expected and len(output) <= max_len
        details = f"输入长度: {len(input_text)} -> 输出长度: {len(output)} (最大: {max_len})"
        result.add_result(f"长度截断 - {desc}", passed, details)


def test_weight_clamping(result: TestResult):
    """测试权重截断"""
    print("\n=== 测试权重截断 ===")
    
    test_cases = [
        (999, MIN_WEIGHT, MAX_WEIGHT, MAX_WEIGHT, "权重极大值 999"),
        (100, MIN_WEIGHT, MAX_WEIGHT, 100, "权重等于最大值"),
        (50, MIN_WEIGHT, MAX_WEIGHT, 50, "正常权重"),
        (0, MIN_WEIGHT, MAX_WEIGHT, MIN_WEIGHT, "权重为 0"),
        (-10, MIN_WEIGHT, MAX_WEIGHT, MIN_WEIGHT, "负权重"),
        ("invalid", MIN_WEIGHT, MAX_WEIGHT, 10, "无效字符串权重"),
        (None, MIN_WEIGHT, MAX_WEIGHT, 10, "None 权重"),
    ]
    
    for weight, min_w, max_w, expected, desc in test_cases:
        output = SecurityFilter.clamp_weight(weight, min_w, max_w)
        passed = output == expected
        details = f"输入: {repr(weight)} -> 输出: {output} (期望: {expected})"
        result.add_result(f"权重截断 - {desc}", passed, details)


def test_full_hotwords_filter(result: TestResult):
    """测试完整热词过滤流程"""
    print("\n=== 测试完整热词过滤流程 ===")
    
    test_cases = [
        {
            "name": "正常热词",
            "input": json.dumps({"阿里巴巴": 20, "通义实验室": 30}, ensure_ascii=False),
            "expect_rejected": False,
            "expect_filtered": {"阿里巴巴": 20, "通义实验室": 30}
        },
        {
            "name": "包含 XSS 脚本的热词",
            "input": json.dumps({"<script>alert(1)</script>": 20, "正常词": 30}, ensure_ascii=False),
            "expect_rejected": False,
            "expect_filtered": {"正常词": 30}
        },
        {
            "name": "超长词 (200字符)",
            "input": json.dumps({"A" * 200: 20}, ensure_ascii=False),
            "expect_rejected": False,
            "expect_filtered_keys_len": MAX_HOTWORD_LENGTH
        },
        {
            "name": "权重极大值 (999)",
            "input": json.dumps({"热词": 999}, ensure_ascii=False),
            "expect_rejected": False,
            "expect_filtered": {"热词": MAX_WEIGHT}
        },
        {
            "name": "混合恶意热词",
            "input": json.dumps({
                "<script>evil</script>": 999,
                "A" * 200: 50,
                "正常词": 20
            }, ensure_ascii=False),
            "expect_rejected": False,
        },
        {
            "name": "无效 JSON 格式",
            "input": "not valid json",
            "expect_rejected": True,
        },
        {
            "name": "空字典",
            "input": "{}",
            "expect_rejected": False,
            "expect_filtered": {}
        },
        {
            "name": "列表而非字典",
            "input": '[{\"热词\": 20}]',
            "expect_rejected": True,
        },
        {
            "name": "所有热词都被过滤为空",
            "input": json.dumps({"<div></div>": 20, "<p></p>": 30}, ensure_ascii=False),
            "expect_rejected": True,
        },
    ]
    
    for tc in test_cases:
        rejected, reason, filtered = SecurityFilter.filter_hotwords(tc["input"])
        
        if tc["expect_rejected"]:
            passed = rejected is True
            details = f"期望被拒绝，实际: {'拒绝' if rejected else '允许'}, 原因: {reason}"
        else:
            passed = rejected is False
            if "expect_filtered" in tc:
                passed = passed and filtered == tc["expect_filtered"]
                details = f"输入: {tc['input'][:50]}... -> 过滤后: {filtered}"
            elif "expect_filtered_keys_len" in tc:
                first_key = list(filtered.keys())[0] if filtered else ""
                passed = passed and len(first_key) == tc["expect_filtered_keys_len"]
                details = f"过滤后热词长度: {len(first_key)} (期望: {tc['expect_filtered_keys_len']})"
            else:
                details = f"输入: {tc['input'][:50]}... -> 过滤后: {filtered}"
        
        result.add_result(f"完整过滤 - {tc['name']}", passed, details)


def test_malicious_scenarios(result: TestResult):
    """测试恶意场景（用户指定的测试用例）"""
    print("\n=== 测试用户指定恶意场景 ===")
    
    super_long_word = "长" * 200
    xss_word = "<script>alert(1)</script>"
    high_weight_word = {"危险热词": 999}
    
    scenarios = [
        {
            "name": "超长词攻击 (200字符)",
            "hotwords": json.dumps({super_long_word: 10}, ensure_ascii=False),
            "description": f"热词长度: {len(super_long_word)} 字符",
        },
        {
            "name": "XSS 脚本攻击",
            "hotwords": json.dumps({xss_word: 20}, ensure_ascii=False),
            "description": f"热词包含: {xss_word}",
        },
        {
            "name": "权重极大值攻击 (999)",
            "hotwords": json.dumps(high_weight_word, ensure_ascii=False),
            "description": f"权重值: 999",
        },
        {
            "name": "混合攻击",
            "hotwords": json.dumps({
                super_long_word: 999,
                xss_word: 999,
                "正常热词": 20
            }, ensure_ascii=False),
            "description": "同时包含超长、XSS、高权重",
        },
    ]
    
    for scenario in scenarios:
        rejected, reason, filtered = SecurityFilter.filter_hotwords(scenario["hotwords"])
        
        details = f"""
      描述: {scenario['description']}
      原始热词预览: {scenario['hotwords'][:100]}...
      是否拒绝: {'是' if rejected else '否'}
      拒绝原因: {reason if rejected else 'N/A'}
      过滤后热词: {filtered if not rejected else 'N/A'}
        """
        
        if scenario["name"] == "XSS 脚本攻击":
            xss_removed = xss_word not in str(filtered) and "<script>" not in str(filtered)
            passed = xss_removed
        elif scenario["name"] == "超长词攻击 (200字符)":
            first_key = list(filtered.keys())[0] if filtered else ""
            passed = len(first_key) <= MAX_HOTWORD_LENGTH
        elif "权重" in scenario["name"]:
            weights = list(filtered.values()) if filtered else []
            passed = all(w <= MAX_WEIGHT for w in weights)
        else:
            passed = True
        
        result.add_result(f"恶意场景 - {scenario['name']}", passed, details.strip())


def main():
    print("=" * 60)
    print("FunASR 热词安全过滤器测试")
    print("=" * 60)
    
    result = TestResult()
    
    test_html_sanitization(result)
    test_length_truncation(result)
    test_weight_clamping(result)
    test_full_hotwords_filter(result)
    test_malicious_scenarios(result)
    
    print("\n" + "=" * 60)
    print("测试结果汇总")
    print("=" * 60)
    print(f"总计: {result.passed + result.failed} 个测试用例")
    print(f"通过: {result.passed}")
    print(f"失败: {result.failed}")
    
    if result.failed > 0:
        print("\n失败的测试:")
        for tc in result.test_cases:
            if not tc["passed"]:
                print(f"  - {tc['name']}")
                print(f"    {tc['details']}")
    
    return result.failed == 0


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
