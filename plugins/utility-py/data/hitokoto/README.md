# 本地一言语料库（TXT）

本目录由 `utility-py` 插件启动时自动扫描全部 `*.txt` 文件加载至内存离线随机查询（零外网请求、微秒级响应）。

- 语料来源：[hitokoto-osc/sentences-bundle](https://github.com/hitokoto-osc/sentences-bundle)（AGPL-3.0 开源一言官方句库，按 12 大分类整理为 UTF-8 无 BOM `.txt`）。
- 行格式：支持 `句子\t出处\t作者\t编号`（Tab 分隔），也兼容每行直接写一句纯文本；空行和 `#` 开头注释行会自动忽略。
- 可随时直接编辑或往本目录新增自定义 `.txt` 文件，重启容器即可生效。
