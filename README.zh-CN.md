# MCP Ops Toolkit

中文 | [English](README.md)

这是一个面向 Linux 控制机的自托管 Model Context Protocol（MCP）运维网关。它提供紧凑的工具集合，包括安全文件与 Git 操作、带认证的 HTTP 传输、ChatGPT 附件上传、本地文件原生读取、SSH/SFTP 适配，以及可选的云平台和控制面集成。

> **安全警告：**本项目可以暴露高权限操作。完整 root Shell 默认关闭。正式部署前必须审计代码，服务应仅监听回环地址并置于带认证的反向代理或隧道之后，使用独立 Unix 用户，并对白名单提权桥接程序进行严格限制。

## 主要能力

- 紧凑的 FastMCP 外观，减少客户端工具扫描压力。
- Streamable HTTP 支持 Bearer Token 与 `X-API-Key`，使用常量时间比较。
- ChatGPT 附件可原子写入控制机，带大小限制、SHA-256 校验、覆盖保护和旧文件备份。
- 本地文本、图片及二进制文件可作为原生 MCP 内容返回。
- 通过 root 所有的桥接程序执行结构化文件、Git、Python、Node 和 npm 操作。
- 通过外部白名单 SSH 桥接实现持久会话、argv 命令执行、终端交互和 SFTP 风格传输。
- 可选 Azure、Cloudflare、控制面及加密 Secret Broker 适配器。
- 可选完整 root Shell，具备运行时间限制、输出文件限制、分页读取和显式启用开关。

## 目录结构

- `compact_app.py`：公开的紧凑 MCP 工具集合。
- `http_server.py`：带认证的 Streamable HTTP 入口。
- `mcp_main.py`：stdio 入口。
- `safe_ops.py` / `safe_ops_bridge.py`：结构化本地操作。
- `file_content.py`：本地文件的原生 MCP 返回。
- `server.py`：控制面与可选 root Shell 实现。
- `azure_tools.py`、`cloudflare_tools.py`、`ssh_tools.py`、`secret_tools.py`：可选桥接适配器。
- `deploy/systemd/`：通用 systemd 与 sudoers 示例。

## 快速开始

```bash
git clone https://github.com/gaojiefengxswhuhit/mcp-ops-toolkit.git
cd mcp-ops-toolkit
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
export MCP_OPS_ACCESS_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
python http_server.py
```

默认监听 `127.0.0.1:8792`。`/healthz` 无需认证，所有 MCP 路由均需要访问令牌。stdio 模式可运行 `python mcp_main.py`。

## 提权桥接设计

MCP 进程应以非特权用户运行。需要提权的操作调用 `/usr/local/sbin/` 下名称固定、由 root 所有的桥接程序。本仓库包含安全操作桥接和可选 root Shell 桥接。Azure、Cloudflare、SSH 与 Secret Broker 适配器公开调用契约，但不会包含与某台服务器绑定的凭据、主机别名解析和私有部署实现。

预期桥接路径如下，可通过修改源码或建立稳定软链接调整：

```text
/usr/local/sbin/mcp-ops-toolkit-safe-ops
/usr/local/sbin/mcp-ops-toolkit-root-shell
/usr/local/sbin/mcp-ops-toolkit-azure-cli
/usr/local/sbin/mcp-ops-toolkit-cloudflare
/usr/local/sbin/mcp-ops-toolkit-ssh-bridge
/usr/local/sbin/mcp-ops-toolkit-secret-broker
```

## 默认安全边界

- HTTP 默认只监听回环地址。
- 默认开启 DNS 重绑定防护。
- 允许的 Host 与 Origin 由环境变量配置。
- 只有设置 `MCP_OPS_ENABLE_FULL_SHELL=1` 才会启用完整 root Shell。
- 文件读取仅允许配置的目录，并拒绝常见密钥和凭据路径。
- 附件写入采用原子复制，复制后再次校验摘要。
- 真实令牌、主机别名、私有域名、账户标识和凭据必须放在 Git 之外。

生产环境部署前请阅读 [SECURITY.md](SECURITY.md)。

## 测试

```bash
python -m compileall -q .
python test_server_contract.py server.py
python test_compact_contract.py .
```

## 许可证

MIT
