# Security Policy / 安全策略

## English

This project is an administrative gateway and must be treated as security-sensitive software. Run it under a dedicated unprivileged account, bind HTTP to loopback, place authentication in front of every MCP route, keep the unrestricted shell disabled unless absolutely required, and review every sudoers rule. Never commit real tokens, private keys, host inventories, account identifiers, or production configuration.

Please report vulnerabilities through GitHub Private Vulnerability Reporting or a private Security Advisory. Do not publish exploit details in a public issue before a fix is available.

## 中文

本项目属于高敏感运维网关。应使用独立的非特权账户运行，HTTP 仅监听回环地址，所有 MCP 路由前必须启用认证；除非确有必要，不要开启完整 Shell，并逐条审查 sudoers 规则。严禁提交真实令牌、私钥、主机清单、账户标识和生产配置。

发现漏洞后，请通过 GitHub 私有漏洞报告或私有 Security Advisory 提交。在修复发布前，不要在公开 Issue 中披露可利用细节。
