# PROGRESS

## 当前分支

- `remote-ida`

## 已完成改动

- 重新设计了 Windows 远程 IDA MCP 的实例管理模型，核心目标是把 `13337` 固定为主控制实例入口，避免每次切换都起新的对外端口。
- 增加了“主实例 + 副实例”的工作方式：
  - 主实例长期保持运行，持续提供 MCP 服务。
  - 副实例按需启动，用于分析单个二进制。
  - 分析完成后可以关闭副实例，主实例继续保活。
- 增加了实例发现与路由能力：
  - 枚举当前运行的 IDA 实例。
  - 按 `instance_id`、PID、端口、二进制名、输入路径、IDB 路径选择实例。
  - 当前 MCP 会话可切换到指定实例，后续普通工具调用自动转发到该实例。
- 增加了管理工具：
  - `list_instances()`
  - `select_instance(selector)`
  - `open_instance(file_path, autonomous=False, new_database=False, switch=True, timeout=45)`
  - `close_instance(selector, save_current=True)`
- 增加了工作区工具：
  - `workspace_info()`：查看当前 IDA 进程、工作目录、输入文件、IDB 路径等信息。
  - `workspace_list(path="", pattern="*", recursive=False, limit=200)`：在 IDA 主机上浏览文件，支持相对路径按当前输入目录解析。
  - `workspace_shutdown(save_current=True)`：用于副实例保存并退出。
- 修正了远程实例探测：
  - 发现表里增加了 `process_cwd`、`input_path`、`idb_path` 等信息。
  - 对 `0.0.0.0` / `::` 做了连接地址归一化，远程客户端统一转成可连接地址。
- 将实例注册信息从单个 IDB 的局部状态，迁移到 IDA 用户目录下的全局发现目录，便于跨会话、跨实例发现与切换。

## 代码层变更

- 新增 `src/ida_pro_mcp/ida_mcp/api_controller.py`：
  - 负责主实例的路由、实例选择、实例开启/关闭。
- 新增 `src/ida_pro_mcp/ida_mcp/api_workspace.py`：
  - 负责工作目录、文件浏览、保存并退出等单实例管理能力。
- 更新 `src/ida_pro_mcp/ida_mcp/discovery.py`：
  - 增加实例注册、发现、描述、启动逻辑。
  - 记录输入路径、IDB 路径、进程工作目录和启动时间。
- 更新 `src/ida_pro_mcp/server.py`：
  - 让外部 HTTP/MCP 请求能按当前会话转发到目标 IDA 实例。
  - 暴露实例管理相关的代理工具。
- 更新测试：
  - 增加实例发现、注册、选择、转发相关测试。
  - 增加代理传输层测试，覆盖外部 base URL、错误处理和管理工具暴露。

## 验证情况

- 已完成本地构建与测试验证。
- 当前实现已支持在同一个主入口下切换不同 IDA 实例，而不是依赖多个对外端口分别暴露服务。

## 修复记录

- `discovery._find_existing_idb` 之前只检查 `<stem>.i64` / `<stem>.idb`，漏掉 IDA 在 Windows 默认生成的 `<full_name>.i64`（append 形式）。结果 `launch_gui_instance` 把 dll 路径直接传给 IDA，触发「是否覆盖已有数据库」弹窗。已改为先查 append 再查 stem 形式，与 `api_batch._find_idb_path` 保持一致。
  - 触发场景：`open_instance(file_path=steamclient64.dll)` 时已有 `steamclient64.dll.i64`，旧逻辑不识别导致弹窗。
  - 验证：单元测试 `tests/test_server_transport.py` 全部通过。热补丁后无需重启控制器即可生效（见下）。

## 实际运行验证

- 在控制器 (PID 8920, port 13337) 上用 `py_eval` 直接修改 `C:\Users\Admin\AppData\Roaming\Hex-Rays\IDA Pro\plugins\ida_mcp\discovery.py` 中的 `_find_existing_idb` 实现，然后 `importlib.reload` 让控制器立刻采用新版本（不需重启）。
- 重载后 `_controller_port` 全局变量被清空，需要重调 `api_controller.configure_controller(13337, 13337, os.getpid())` 恢复控制器路由钩子。说明：正式重启后这个状态会由 `ida_mcp.py` 的 plugin 启动流程自动重建。
- 端到端测试：
  - `list_instances` → 1 个控制器
  - `open_instance(file_path=steamclient64.dll, switch=false)` → 副实例 PID 8120:13338 启动，**无弹窗**，直接打开现有 `.i64`
  - `select_instance(gui:8120:13338)` → 当前会话切换到副实例
  - 副实例上 `workspace_info` 返回 PID 8120，`func_query` 返回 `steamclient64.dll` 中的函数（路由转发验证通过）
  - `close_instance(gui:8120:13338, save_current=true)` → 副实例保存并退出，session 自动 fallback 回控制器
  - `list_instances` → 列表清空，只剩控制器

## 版本信息

- 包版本已更新为带控制器改动的开发版本。

## 版本信息

- 包版本已更新为带控制器改动的开发版本。
