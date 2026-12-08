# 工程约定

更新日期：2026-12-09。

遵循 [StuHelper 根仓工程约定](https://github.com/StuHelper/stuhelper/blob/develop/AGENTS.md)。本高内聚合仓统一维护存储核心、文件媒体（`media`）、存储贡献与云盘适配器（含已合入归档的原 `storage-contribution` 与 `storage-bhpan`），子模块拥有各自独立的 PostgreSQL 18 schema 并共享本仓运行账号与连接池。

## 专属边界与约束

- 各子模块按 `httpapi/ → 子域包 Service → postgres/` 单向分层；数据层统一使用 `pgx/v5` + `sqlc`、标准迁移工具与平台标准 PG18 `UUIDv7` Outbox，不跨 schema 直接查表。
- 供应商原始云盘容量与平台额度、预占和副本占用严格分离；原始云盘容量仅通过所有者受限端口提供给贡献模块，普通存储 HTTP 接口、审计、日志与事件严禁泄露贡献者原始额度或凭据材料。
- 存储层已实现不可变版本密文保管与密钥轮换；容量余量、迁移预算、副本策略与配额上下界均通过动态配置中心管理；中文文档与界面统一使用「云盘」术语。
- 改接口先维护对应 `contracts/*.openapi.json`，执行 `make generate` 生成服务端代码并同步 `@stuhelper/sdk`。

## 本地验证

- 正式检查设置 `GOWORK=off`；使用独立 PostgreSQL 与供应商夹具运行完整检查，并在模块清单 `scenario_tests` 登记真实测试函数名；真实 BHpan 验收须按负责人授权在隔离目录单独执行并报告。
