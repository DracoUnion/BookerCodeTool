# 名称重叠但 CVE 不同的条目

## 条目 A

CVE-2021-0001：Apache 反序列化 RCE，产品 Apache HTTP Server，攻击面 HTTP 反序列化接口。

## 条目 B

CVE-2021-0002：Apache 反序列化 RCE（另一组件），产品 Apache Tomcat，攻击面 8080 端口。

两个条目名称高度重叠，但 CVE 与受影响产品不同，应保留为两条并标注别名关系，而非强行合并。
