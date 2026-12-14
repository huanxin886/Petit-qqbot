#!/usr/bin/env bash
# 在服务器上手动触发发版推送并打印完整报告 JSON。
#
# 用法：scripts/release-push-test.sh [tag|latest] [test|all] [--force] [--dry-run]
#   tag     省略或 latest：按轮询规则取最新版（跳过草稿与 -preview./.preview. 预览版）
#   test    推到 [release_push].test_group_openid（默认）
#   all     推到 target_group_openids
#   --force 越过预览过滤与幂等拦截重推
#   --dry-run 只解析版本与目标、检查幂等，不下载不发送
#
# 环境变量：
#   HX_QQBOT_ADMIN_TOKEN  Admin Bearer 令牌（必填，不会回显）
#   HX_QQBOT_ADMIN_URL    宿主地址，默认 http://127.0.0.1:8080
#   HX_QQBOT_BOT_ID       默认 main
set -euo pipefail

usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

tag="latest"
target="test"
force=false
dry_run=false
positional=0
for arg in "$@"; do
  case "$arg" in
    --force) force=true ;;
    --dry-run) dry_run=true ;;
    -h|--help) usage ;;
    -*) echo "unknown option: $arg" >&2; usage ;;
    *)
      positional=$((positional + 1))
      case "$positional" in
        1) tag="$arg" ;;
        2) target="$arg" ;;
        *) echo "too many arguments" >&2; usage ;;
      esac
      ;;
  esac
done

case "$target" in
  test|all) ;;
  *) echo "target must be test or all, got: $target" >&2; exit 2 ;;
esac
# tag 只允许常见版本字符，避免拼 JSON 时被注入。
if ! [[ "$tag" =~ ^[A-Za-z0-9._+-]+$ ]]; then
  echo "invalid tag: $tag" >&2
  exit 2
fi

if [[ -z "${HX_QQBOT_ADMIN_TOKEN:-}" ]]; then
  echo "HX_QQBOT_ADMIN_TOKEN is not set" >&2
  exit 2
fi
base_url="${HX_QQBOT_ADMIN_URL:-http://127.0.0.1:8080}"
bot_id="${HX_QQBOT_BOT_ID:-main}"
if ! [[ "$bot_id" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "invalid HX_QQBOT_BOT_ID: $bot_id" >&2
  exit 2
fi

body=$(printf '{"bot_id":"%s","tag":"%s","target":"%s","force":%s,"dry_run":%s,"async_run":true}' \
  "$bot_id" "$tag" "$target" "$force" "$dry_run")

# 令牌经进程替换以文件形式交给 curl，不出现在命令行参数里（ps 不可见）。
response=$(curl -sS --max-time 25 \
  -H @<(printf 'Authorization: Bearer %s\n' "$HX_QQBOT_ADMIN_TOKEN") \
  -H 'Content-Type: application/json' \
  -X POST --data "$body" \
  -w '\n%{http_code}' \
  "${base_url%/}/admin/release-push/trigger")

http_code="${response##*$'\n'}"
init_json="${response%$'\n'*}"
if [[ "$http_code" != "200" ]]; then
  printf '%s\n' "$init_json" >&2
  echo "HTTP $http_code" >&2
  exit 1
fi

job_id=$(printf '%s' "$init_json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
d = d.get("data", d) if isinstance(d, dict) else {}
print(d.get("job_id", ""))
')
if [[ -z "$job_id" ]]; then
  echo "missing job_id: $init_json" >&2
  exit 1
fi

json=""
deadline=$(( $(date +%s) + 900 ))
while (( $(date +%s) < deadline )); do
  poll=$(curl -sS --max-time 15 \
    -H @<(printf 'Authorization: Bearer %s\n' "$HX_QQBOT_ADMIN_TOKEN") \
    "${base_url%/}/admin/release-push/status?bot_id=${bot_id}&job_id=${job_id}")
  done_report=$(printf '%s' "$poll" | python3 -c '
import json, sys
d = json.load(sys.stdin)
d = d.get("data", d) if isinstance(d, dict) else {}
job = d.get("job") or {}
if job.get("status") == "done" and job.get("report") is not None:
    print(json.dumps(job["report"], ensure_ascii=False, indent=2))
')
  if [[ -n "$done_report" ]]; then
    json="$done_report"
    break
  fi
  sleep 2
done
if [[ -z "$json" ]]; then
  echo "timed out waiting for job $job_id" >&2
  exit 1
fi

printf '%s\n' "$json"

# 业务层面检查：版本级 error 非空，或任一非 skipped 群未送达，都返回非 0 退出码。
printf '%s\n' "$json" | python3 -c '
import json, sys
data = json.load(sys.stdin)
err = data.get("error")
if err:
    print("release_push error:", err, file=sys.stderr)
    sys.exit(1)
if not data.get("dry_run"):
    for g in data.get("groups", []):
        if g.get("skipped") is None and g.get("status") is None:
            print("group failed:", g.get("group_openid"), file=sys.stderr)
            sys.exit(1)
'
