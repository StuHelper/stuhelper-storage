# 工程约定

更新日期：2026-12-09。

遵循 [StuHelper 根仓工程约定](https://github.com/StuHelper/stuhelper/blob/develop/AGENTS.md)。本仓库合并维护存储核心（根包）、文件与媒体网关（`media/`）、用户存储贡献（`contribution/`）和北航云盘协议适配（`bhpan/`）；各子模块独占各自的 PostgreSQL 18 schema，共用本仓数据库运行账号与连接池。

## 职责与技术约束

- 各子模块按 `httpapi/ → 子域包 Service → postgres/` 单向调用；数据层统一使用 `pgx/v5` + `sqlc`、标准迁移工具和 `stuhelper-platform` 的 PostgreSQL 18 `UUIDv7` Outbox，禁止跨 schema 直接查表。
- 云盘账号的原始总容量与平台申报额度、预占空间及副本占用分开记录；原始云盘容量只通过受限接口提供给本人贡献页，普通存储 HTTP 接口、审计、日志和事件禁止泄露贡献者原始额度或登录凭据。
- 受限文件从上传阶段起按版本独立密钥加密并支持密钥轮换；安全余量、迁移并发预算、目标副本数和配额上下限均在后台配置中心管理；中文文档与界面统一使用「云盘」一词。
- 修改接口时先改对应 `contracts/*.openapi.json`，执行 `make generate` 生成服务端代码并同步更新 `@stuhelper/sdk`。

## 本地验证

- 正式检查设置 `GOWORK=off`；使用隔离 PostgreSQL 与本地模拟云盘夹具运行完整检查，并在模块清单 `scenario_tests` 登记真实测试函数名；真实 BHpan 账号验收须取得负责人授权后在隔离目录单独执行。
