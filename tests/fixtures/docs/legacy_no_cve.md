# 古早技术书：FTP 认证绕过（无 CVE）

> 摘自 1998 年《网络服务安全实务》第 7 章。本章不涉及任何 CVE 编号。

## 概述

早期 FTP Server X 的认证机制存在缺陷：在 3.2 及更早版本中，客户端可在 USER 之后
直接发送 PASS 而跳过校验。攻击面集中在 21 端口的控制连接上。

## 攻击条件

- 产品：FTP Server X，版本 <= 3.2
- 攻击面：21 端口控制连接
- 平台：Solaris / AIX

## 示例（古早 Shell）

```sh
# 用 telnet 手工构造控制通道
telnet target 21
USER anon
PASS
```

## 缓解

升级到 3.3 或使用被动模式并限制来源 IP。
