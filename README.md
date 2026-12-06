# DNS 分流探针（dns-split-probe）

在 Windows 11 上对比不同 DNS 解析器对国内/海外域名的应答，辅助判断是否存在 DNS 分流、内网解析或劫持。

## 用法

- 双击或在命令行运行 `run_probe.bat`（可追加参数），结果写入 `probe_logs\log_<随机数>.txt`，其中先保存 `ipconfig /all`，再追加探针输出。
- 直接运行（只依赖 Python 3 标准库，无需安装第三方包；需在 Windows 上运行，因为会调用 PowerShell 与 ipconfig）：
  `python dns_split_probe.py --names baidu.com bilibili.com github.com`
- `run_probe.bat` 默认调用 PATH 里的 `python`；如果解释器不在 PATH 中，可先 `set DNS_PROBE_PYTHON=D:\path\to\python.exe` 指定完整路径（该环境变量只在本机设置，不要写进脚本）。
- 可选参数：`--resolvers 223.5.5.5 8.8.8.8` 指定解析器；`--rounds 3` 多轮；`--timeout 2.0` 秒；`--json` 机器可读输出。

## 输出怎么读

默认解析器 = 本机各网卡配置的 IPv4 DNS（去重）+ `100.100.100.100`。每个域名给出 rcode、耗时、A 记录与标记：
`sinkhole`（返回 0.0.0.0/127.0.0.1）、`internal`（返回 100.64.0.0/10 运营商级 NAT 内网段）、`timeout`（超时无应答）。
summary 按解析器统计成功数、超时数、内网地址数。

## 原理与局限

- Windows 按目标网卡及其接口跃点数选择 DNS 服务器，多网卡（Wi-Fi、有线、VPN、虚拟网卡）可能得到不同 resolver；`ipconfig /all` 是判断当时各网卡配置的依据。
- Tailscale MagicDNS 通常为每张网卡下发 `100.100.100.100`，对自有域名走 split DNS / NRPT 规则定向到内网解析，公网域名则转发到上游；返回 100.x 地址常意味着解析到了 tailnet 内主机。
- TUN 模式的代理（含部分 Clash/Mihomo TUN、全局 VPN）可能接管路由并改写全局 resolver，使原本直连的查询也经代理解析，从而出现国内外差异或假 IP。
- 本探针只做 IPv4/UDP 53 明文 A 记录查询：IPv6 DNS、DoH/DoT/DoQ 加密解析、浏览器自带安全 DNS 与系统 DNS 缓存都不在其覆盖范围内，需要另外检查（如查看浏览器安全 DNS 设置、NRPT 规则及各网卡 IPv6 DNS）。

## 日志与隐私

- `probe_logs/` 下的日志开头是 `ipconfig /all`，会包含本机主机名、网卡描述、MAC 地址、DNS 后缀等隐私信息，已在 `.gitignore` 中忽略；如需公开分享日志请先自行脱敏。
- 探针本身只读取本机网卡配置的 DNS 地址，并向这些解析器和 `100.100.100.100` 发送 DNS 查询，不上传任何数据。

已通过 ty + ruff 检查
