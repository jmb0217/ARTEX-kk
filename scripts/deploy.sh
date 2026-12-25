#!/usr/bin/env bash
# 服务器侧一键更新（单文件，无依赖）：把 ARTEX 主服务（artex + docker-socket-proxy）
# 切到指定镜像标签，自动更新 .env、拉取镜像、重建容器、健康检查、清理旧 dev 镜像并打印日志。
#
# 用法（放在部署目录根或 scripts/ 下都可以）：
#   ./deploy.sh                  # 沿用 .env 当前的 ARTEX_TAG
#   ./deploy.sh v0.3.42-dev.10   # 更新 .env 的 ARTEX_TAG 并升级
#   ./deploy.sh --tag v0.3.42-dev.10 --no-pull
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# 服务器默认部署目录：/data/ARTEX（可用 ARTEX_DEPLOY_DIR 覆盖）。
# 先指定部署目录，脚本会自动 cd 过去，因此可以从任意目录执行本脚本。
DEPLOY_DIR="${ARTEX_DEPLOY_DIR:-}"
if [ -z "$DEPLOY_DIR" ] && [ -f "/data/ARTEX/docker-compose.yml" ]; then
  DEPLOY_DIR="/data/ARTEX"
fi
if [ -z "$DEPLOY_DIR" ] && [ -f "$SCRIPT_DIR/docker-compose.yml" ]; then
  DEPLOY_DIR="$SCRIPT_DIR"
fi
if [ -z "$DEPLOY_DIR" ] && [ -f "$SCRIPT_DIR/../docker-compose.yml" ]; then
  DEPLOY_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
fi
if [ -z "$DEPLOY_DIR" ] && [ -f "./docker-compose.yml" ]; then
  DEPLOY_DIR="$(pwd)"
fi

usage() {
  cat <<'EOF'
用法：
  ./deploy.sh [TAG] [选项]

不传 TAG 时沿用 .env 中的 ARTEX_TAG；传入 TAG 时会先写回 .env 的 ARTEX_TAG 再拉取升级。
部署成功后会清理同一镜像仓库下当前 TAG 以外的 *-dev.* 旧镜像，当前部署版本保留。

选项：
  --tag TAG     指定镜像标签（同位置参数 TAG）
  --no-pull     跳过 docker compose pull（仅重建容器）
  -h, --help    显示帮助

示例：
  ./deploy.sh v0.3.42-dev.10
  ./deploy.sh --tag v0.3.42-dev.10 --no-pull
EOF
}

die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }

# 读取/写入 .env 的 KEY=VALUE（不依赖 sed 分隔符，保留其余行）。
env_get() {
  local key="$1" file="${2:-.env}"
  [ -f "$file" ] || return 0
  awk -v k="$key" '
    index($0, k "=") == 1 {
      val = substr($0, length(k) + 2)
      sub(/\r$/, "", val)
      found = val
    }
    END {
      if (length(found) >= 2) {
        c1 = substr(found, 1, 1)
        c2 = substr(found, length(found), 1)
        if ((c1 == "\"" && c2 == "\"") || (c1 == "\x27" && c2 == "\x27")) {
          found = substr(found, 2, length(found) - 2)
        }
      }
      print found
    }
  ' "$file"
}

env_set() {
  local key="$1" val="$2" file="${3:-.env}" tmp
  umask 077
  [ -f "$file" ] || : > "$file"
  tmp="${file}.tmp.$$"
  awk -v k="$key" -v v="$val" '
    BEGIN { done = 0 }
    index($0, k "=") == 1 {
      if (!done) { print k "=" v; done = 1 }
      next
    }
    { print }
    END { if (!done) print k "=" v }
  ' "$file" > "$tmp"
  mv "$tmp" "$file"
}

TAG=""
DO_PULL=1
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --no-pull) DO_PULL=0; shift ;;
    --tag)
      [ "$#" -ge 2 ] || die "--tag 需要标签参数"
      TAG="$2"
      shift 2
      ;;
    -*)
      die "未知选项：$1"
      ;;
    *)
      if [ -n "$TAG" ]; then
        die "只能指定一个标签：$TAG / $1"
      fi
      TAG="$1"
      shift
      ;;
  esac
done

[ -n "$DEPLOY_DIR" ] || die "未找到 docker-compose.yml，请在 ARTEX 部署目录或其 scripts/ 目录下执行"
cd "$DEPLOY_DIR"

[ -f .env ] || die "未找到 .env，请先完成部署初始化"
command -v docker >/dev/null 2>&1 || die "未找到 docker 命令"
docker compose version >/dev/null 2>&1 || die "未找到 docker compose 插件"

if [ -n "$TAG" ]; then
  case "$TAG" in
    *[[:space:]]*) die "镜像标签非法：${TAG}" ;;
  esac
  old_tag="$(env_get ARTEX_TAG .env)"
  env_set ARTEX_TAG "$TAG" .env
  info "已将 .env 的 ARTEX_TAG 从 ${old_tag:-<空>} 更新为 ${TAG}"
else
  TAG="$(env_get ARTEX_TAG .env)"
  [ -n "$TAG" ] || die "未指定标签且 .env 未设置 ARTEX_TAG"
fi

IMAGE="$(env_get ARTEX_IMAGE .env)"
[ -n "$IMAGE" ] || IMAGE="ruoji6/artex"
info "部署目录：${DEPLOY_DIR}"
info "目标镜像：${IMAGE}:${TAG}"

if [ "$DO_PULL" = "1" ]; then
  info "拉取镜像…"
  docker compose pull artex docker-socket-proxy
fi

info "重建并启动 artex / docker-socket-proxy…"
docker compose up -d artex docker-socket-proxy

# 健康检查：/api/health 返回 2xx，或开启 Basic Auth 时返回 401，都视为就绪。
HEALTH_URL="${ARTEX_HEALTH_URL:-http://127.0.0.1:8787/api/health}"
TIMEOUT="${ARTEX_HEALTH_TIMEOUT:-60}"
info "等待服务就绪（${HEALTH_URL}，超时 ${TIMEOUT}s）…"
start_ts="$(date +%s)"
healthy=0
while :; do
  code=""
  if command -v curl >/dev/null 2>&1; then
    code="$(curl --noproxy '*' -sS --max-time 3 -o /dev/null -w '%{http_code}' "$HEALTH_URL" 2>/dev/null || true)"
  elif command -v wget >/dev/null 2>&1; then
    if wget -q -T 3 -O /dev/null "$HEALTH_URL" 2>/dev/null; then code="200"; fi
  fi
  case "$code" in
    2??|401) healthy=1; break ;;
  esac
  cid="$(docker compose ps -q artex 2>/dev/null || true)"
  if [ -n "$cid" ]; then
    state="$(docker inspect --format '{{.State.Status}}' "$cid" 2>/dev/null || true)"
    if [ "$state" = "exited" ] || [ "$state" = "dead" ]; then
      warn "artex 容器异常退出（state=${state}）"
      break
    fi
  fi
  now_ts="$(date +%s)"
  [ $((now_ts - start_ts)) -lt "$TIMEOUT" ] || break
  sleep 2
done

if [ "$healthy" != "1" ]; then
  warn "服务未通过健康检查，最近日志："
  docker compose logs --tail 40 artex || true
  die "部署失败，请查看上方日志"
fi

ok "健康检查通过：${HEALTH_URL}"
info "最近日志："
docker compose logs --tail 20 artex || true

# 只清理同一镜像仓库下的旧 dev 标签；当前部署 TAG 始终保留。删除失败只告警，
# 不影响已经成功完成的部署（例如旧镜像仍被某个已停止容器引用）。
cleanup_old_dev_images() {
  local target="${IMAGE}:${TAG}" ref repo tag
  local removed=0 failed=0
  info "清理旧版本镜像（保留 ${target}）…"
  while IFS= read -r ref; do
    [ -n "$ref" ] || continue
    repo="${ref%:*}"
    tag="${ref##*:}"
    [ "$repo" = "$IMAGE" ] || continue
    case "$tag" in
      *-dev.*) ;;
      *) continue ;;
    esac
    if [ "$ref" = "$target" ]; then
      continue
    fi
    if docker rmi "$ref" >/dev/null 2>&1; then
      info "已删除旧镜像：${ref}"
      removed=$((removed + 1))
    else
      warn "旧镜像删除失败（可能仍被容器使用）：${ref}"
      failed=$((failed + 1))
    fi
  done < <(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null)
  if [ "$removed" -eq 0 ] && [ "$failed" -eq 0 ]; then
    info "没有需要清理的旧版本镜像"
  fi
}

cleanup_old_dev_images || true
ok "部署完成：${IMAGE}:${TAG}"
