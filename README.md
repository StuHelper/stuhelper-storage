---
type: index
status: Accepted
updated: 2026-12-06
---

# StuHelper Storage

StuHelper 的通用存储库，负责实例和准入、容量账本、对象、副本、任务、审计与 outbox。默认目标为三份完整副本，两个独立账号各有一份合规副本通过 SHA-256 校验后允许业务首次引用。

采用两份发布门槛时，如果当前没有符合准入且有足够容量的贡献账号，也没有仍有效的贡献账号副本预占，一份已校验的私有 COS 副本即可首次引用。Storage 显示欠副本并继续补齐。详见[存储核心规格](docs/spec/storage.md#接口与数据)。

课程资料、文件元数据、贡献同意与奖励由对应模块管理。调用方经公开 Go 接口或 HTTP 契约操作存储。服务端按动作、对象和保护范围校验当前权限。运行身份只访问 `storage` schema，迁移由独立身份执行。

## 模块依赖

本仓库使用同一个 Go module，包含 [BHpan 协议适配](bhpan/README.md)、[媒体文件](media/README.md)和[存储贡献](contribution/README.md)。各业务域保留自己的 `module.json`、公开契约和数据库边界。

`module.json` 声明通用存储没有必需业务模块，BHpan 是可选的供应商适配。宿主装配身份、凭据解析和存储驱动。未启用 BHpan 时，其他已装配驱动可独立提供存储能力。

`contracts/storage.openapi.json` 定义存储 HTTP 接口。贡献模块经受限的 Go 接口读取本人云盘容量和控制实例，云盘原始读数与平台账本分开保存。详见[存储规格](docs/spec/storage.md#贡献扩展接口)。

## 开发与验证

使用工作区声明的 Go、Node.js 和 pnpm。在仓库根目录执行 `make setup` 安装锁定工具，再运行 `bash scripts/check-with-postgres.sh`，启动仅监听本地 socket 的临时 PostgreSQL 并执行 CI 检查。

使用已有专用测试服务器时，为 `make check` 设置 `STUHELPER_STORAGE_TEST_DSN`、`STUHELPER_MEDIA_TEST_DSN` 和 `STUHELPER_CONTRIBUTION_TEST_DSN`。`make generate` 更新存储、媒体文件和存储贡献的 Go 与 TypeScript SDK。

`module.json` 的 `scenario_tests` 按规格编号登记实际测试函数。单仓检查覆盖生成一致性、浏览器 SDK、独立数据库身份、文档与工作流。供应商回归使用协议夹具，宿主组合和真实账号验证见[存储实施状态](https://github.com/StuHelper/stuhelper/blob/develop/docs/development/storage-module.md)。
