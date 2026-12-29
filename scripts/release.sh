#!/usr/bin/env bash
# 本地一键发布：
#   1. 构建前端静态导出（可跳过）
#   2. 交叉编译内嵌前端的 Linux 二进制
#   3. 构建 Docker 镜像
#   4. 推送镜像到 ACR（自动读取本机 Docker 凭据）
#   5. 推送当前 git 分支到远端（默认 fork）
#   6. 更新本地 .env 的 ARTEX_TAG，并打印服务器更新命令
#
# 用法：
#   ./scripts/release.sh                     # 自动递增 .env 的 ARTEX_TAG（v1.01→v1.02 或 *-dev.N→N+1）
#   ./scripts/release.sh v1.01               # 指定镜像标签
#   ./scripts/release.sh --skip-web          # 前端未改动时复用 server/webui/dist
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/deploy-lib.sh
. ./scripts/deploy-lib.sh

usage() {
  if [ "$ARTEX_SCRIPT_LANG" = "zh" ]; then
    cat <<'EOF'
用法：
  ./scripts/release.sh [TAG] [选项]

不传 TAG 时自动读取 .env 的 ARTEX_TAG 并递增：v1.01→v1.02，或 *-dev.N→dev.N+1。

选项：
  --tag TAG        指定镜像标签（同位置参数 TAG）
  --no-bump        使用 .env 当前的 ARTEX_TAG，不自动递增
  --skip-web       跳过前端构建，复用 server/webui/dist
  --no-git         不执行 git push
  --no-push        只本地构建镜像，不推送镜像
  --allow-dirty    允许已跟踪文件有未提交改动（默认要求工作区干净）
  --remote NAME    git 推送的远端（默认 fork）
  --arch ARCH      目标架构（默认 amd64）
  -h, --help       显示帮助

示例：
  ./scripts/release.sh
  ./scripts/release.sh --skip-web
  ./scripts/release.sh v1.01 --skip-web
EOF
  else
    cat <<'EOF'
Usage:
  ./scripts/release.sh [TAG] [options]

Without TAG, increments ARTEX_TAG in .env: v1.01→v1.02, or *-dev.N→dev.N+1.

Options:
  --tag TAG        Image tag (same as positional TAG)
  --no-bump        Reuse the current ARTEX_TAG in .env
  --skip-web       Skip the frontend build and reuse server/webui/dist
  --no-git         Skip git push
  --no-push        Build the image locally without pushing
  --allow-dirty    Allow uncommitted tracked changes (default: require clean tree)
  --remote NAME    Git remote to push to (default: fork)
  --arch ARCH      Target architecture (default: amd64)
  -h, --help       Show help

Examples:
  ./scripts/release.sh
  ./scripts/release.sh --skip-web
  ./scripts/release.sh v1.01 --skip-web
EOF
  fi
}

TAG=""
NO_BUMP=0
SKIP_WEB=0
DO_GIT=1
DO_PUSH=1
ALLOW_DIRTY=0
REMOTE="${ARTEX_GIT_REMOTE:-fork}"
ARCH="amd64"
NEXT_TAG=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --tag)
      [ "$#" -ge 2 ] || die_l "--tag 需要标签参数" "--tag requires a value"
      TAG="$2"
      shift 2
      ;;
    --no-bump) NO_BUMP=1; shift ;;
    --skip-web) SKIP_WEB=1; shift ;;
    --no-git) DO_GIT=0; shift ;;
    --no-push) DO_PUSH=0; shift ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    --remote)
      [ "$#" -ge 2 ] || die_l "--remote 需要远端名" "--remote requires a name"
      REMOTE="$2"
      shift 2
      ;;
    --arch)
      [ "$#" -ge 2 ] || die_l "--arch 需要架构参数" "--arch requires a value"
      ARCH="$2"
      shift 2
      ;;
    -*)
      die_l "未知选项：$1" "Unknown option: $1"
      ;;
    *)
      if [ -n "$TAG" ]; then
        die_l "只能指定一个标签：$TAG / $1" "Only one tag may be given: $TAG / $1"
      fi
      TAG="$1"
      shift
      ;;
  esac
done

for cmd in go docker node git; do
  command -v "$cmd" >/dev/null 2>&1 || die_l "未找到 ${cmd} 命令" "${cmd} command not found"
done
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die_l "当前目录不是 git 仓库" "Not inside a git repository"
[ -f .env ] || die_l "未找到 .env，请先完成本地部署初始化" ".env not found; initialize your local deployment first"

IMAGE="$(env_get ARTEX_IMAGE .env)"
[ -n "$IMAGE" ] || die_l ".env 未设置 ARTEX_IMAGE" "ARTEX_IMAGE is empty in .env"

# ── 计算/校验标签 ──────────────────────────────────────────────────────
if [ -z "$TAG" ]; then
  CUR_TAG="$(env_get ARTEX_TAG .env)"
  if [ "$NO_BUMP" = "1" ]; then
    TAG="$CUR_TAG"
  elif [[ "$CUR_TAG" =~ ^(.+-dev\.)([0-9]+)$ ]]; then
    TAG="${BASH_REMATCH[1]}$((10#${BASH_REMATCH[2]} + 1))"
  elif [[ "$CUR_TAG" =~ ^v([0-9]+)\.([0-9]{2})$ ]]; then
    # v1.01 → v1.02 … v1.99 → v2.00
    next_major="${BASH_REMATCH[1]}"
    next_minor="$((10#${BASH_REMATCH[2]} + 1))"
    if [ "$next_minor" -ge 100 ]; then
      next_major="$((10#$next_major + 1))"
      next_minor=0
    fi
    TAG="$(printf 'v%d.%02d' "$next_major" "$next_minor")"
  else
    die_l "无法从 .env 的 ARTEX_TAG（${CUR_TAG:-<空>}）自动递增版本，请显式传入 TAG 或 --tag" \
          "Cannot auto-increment ARTEX_TAG (${CUR_TAG:-<empty>}) from .env; pass TAG or --tag explicitly"
  fi
fi
[ -n "$TAG" ] || die_l "镜像标签不能为空" "Image tag must not be empty"
case "$TAG" in
  *[[:space:]]*) die_l "镜像标签非法：${TAG}" "Invalid image tag: ${TAG}" ;;
esac

# ── git 前置检查 ───────────────────────────────────────────────────────
BRANCH="$(git branch --show-current)"
if [ "$DO_GIT" = "1" ]; then
  [ -n "$BRANCH" ] || die_l "当前处于 detached HEAD，无法推送分支" "Detached HEAD; cannot push a branch"
  git remote get-url "$REMOTE" >/dev/null 2>&1 || die_l "git 远端 ${REMOTE} 不存在" "Git remote ${REMOTE} does not exist"
  if [ "$ALLOW_DIRTY" != "1" ]; then
    if ! git diff --quiet || ! git diff --cached --quiet; then
      die_l "工作区有未提交的已跟踪改动，请先 commit（或加 --allow-dirty / --no-git）" \
            "Working tree has uncommitted tracked changes; commit first (or pass --allow-dirty / --no-git)"
    fi
  fi
fi

info_l "发布目标：${IMAGE}:${TAG}（架构 ${ARCH}，分支 ${BRANCH:-detached}）" \
       "Release target: ${IMAGE}:${TAG} (arch ${ARCH}, branch ${BRANCH:-detached})"

# ── 1. 前端静态导出 ────────────────────────────────────────────────────
if [ "$SKIP_WEB" = "1" ]; then
  [ -d server/webui/dist ] || die_l "--skip-web 需要已有的 server/webui/dist" "--skip-web requires an existing server/webui/dist"
  info_l "跳过前端构建，复用 server/webui/dist" "Skipping frontend build; reusing server/webui/dist"
else
  if [ ! -d web/node_modules ]; then
    info_l "安装前端依赖（npm ci）…" "Installing frontend dependencies (npm ci)..."
    (cd web && npm ci)
  fi
  info_l "构建前端静态导出…" "Building static frontend export..."
  (cd web && NEXT_EXPORT=1 node node_modules/next/dist/bin/next build)
  [ -d web/out ] || die_l "前端构建产物 web/out 不存在" "Frontend export web/out not found"
  rm -rf server/webui/dist
  cp -r web/out server/webui/dist
fi

# ── 2. 编译 Linux 二进制 ───────────────────────────────────────────────
VERSION="${TAG#v}"
mkdir -p "dist/${ARCH}"
info_l "编译 linux/${ARCH} 二进制（版本 ${VERSION}）…" "Building linux/${ARCH} binary (version ${VERSION})..."
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build \
  -tags embedui \
  -ldflags "-s -w -buildid= -X main.version=${VERSION}" \
  -o "dist/${ARCH}/artex" ./cmd/artex

# ── 3. 构建 Docker 镜像 ────────────────────────────────────────────────
info_l "构建镜像 ${IMAGE}:${TAG}…" "Building image ${IMAGE}:${TAG}..."
DOCKER_BUILDKIT="${DOCKER_BUILDKIT:-0}" docker build \
  --build-arg "TARGETARCH=${ARCH}" \
  -t "${IMAGE}:${TAG}" .

# 本地 .env 跟随新标签（镜像已在本地构建完成）。
env_set ARTEX_TAG "$TAG" .env
info_l "本地 .env 的 ARTEX_TAG 已更新为 ${TAG}" "Local .env ARTEX_TAG set to ${TAG}"

# ── 4. 推送镜像 ────────────────────────────────────────────────────────
push_image() {
  local registry="${IMAGE%%/*}"
  # 没有 registry 前缀（如 artex:tag）说明是 Docker Hub，直接走默认凭据。
  if [ "$registry" = "$IMAGE" ] || { [[ "$registry" != *.* ]] && [[ "$registry" != *:* ]]; }; then
    docker push "${IMAGE}:${TAG}"
    return 0
  fi

  local helper="" cand
  for cand in docker-credential-desktop.exe docker-credential-desktop \
              docker-credential-osxkeychain docker-credential-wincred.exe docker-credential-pass; do
    if command -v "$cand" >/dev/null 2>&1; then
      helper="$cand"
      break
    fi
  done
  if [ -z "$helper" ]; then
    docker push "${IMAGE}:${TAG}"
    return 0
  fi

  local cred user secret auth tmpcfg
  if ! cred="$(printf '%s\n' "$registry" | "$helper" get 2>/dev/null)" || [ -z "$cred" ]; then
    warn_l "未能从 ${helper} 读取 ${registry} 的凭据，尝试直接推送" \
           "Could not read credentials for ${registry} from ${helper}; trying direct push"
    docker push "${IMAGE}:${TAG}"
    return 0
  fi
  user="$(printf '%s' "$cred" | sed -n 's/.*"Username"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  secret="$(printf '%s' "$cred" | sed -n 's/.*"Secret"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  if [ -z "$user" ] || [ -z "$secret" ]; then
    warn_l "凭据内容不完整，尝试直接推送" "Incomplete credentials; trying direct push"
    docker push "${IMAGE}:${TAG}"
    return 0
  fi
  auth="$(printf '%s:%s' "$user" "$secret" | base64 | tr -d '\r\n')"
  # 用临时 DOCKER_CONFIG，避免 Git Bash 下找不到 docker-credential-desktop
  # 导致 docker push 报 "executable file not found in %PATH%"。
  tmpcfg="$(mktemp -d)"
  printf '{"auths":{"%s":{"auth":"%s"}}}\n' "$registry" "$auth" > "$tmpcfg/config.json"
  push_cfg="$tmpcfg"
  if command -v cygpath >/dev/null 2>&1; then
    push_cfg="$(cygpath -m "$tmpcfg")"
  fi
  local push_rc=0
  DOCKER_CONFIG="$push_cfg" docker push "${IMAGE}:${TAG}" || push_rc=$?
  rm -rf "$tmpcfg"
  return "$push_rc"
}

if [ "$DO_PUSH" = "1" ]; then
  info_l "推送镜像 ${IMAGE}:${TAG}…" "Pushing image ${IMAGE}:${TAG}..."
  push_image
else
  info_l "跳过镜像推送（--no-push）" "Skipping image push (--no-push)"
fi

# ── 5. 推送 git 分支 ───────────────────────────────────────────────────
if [ "$DO_GIT" = "1" ]; then
  info_l "推送分支 ${BRANCH} → ${REMOTE}…" "Pushing branch ${BRANCH} to ${REMOTE}..."
  git push "$REMOTE" "$BRANCH"
else
  info_l "跳过 git 推送（--no-git）" "Skipping git push (--no-git)"
fi

# ── 完成 ───────────────────────────────────────────────────────────────
ok_l "发布完成：${IMAGE}:${TAG}" "Released: ${IMAGE}:${TAG}"
info_l "服务器上执行以下命令更新：" "Run this on the server to deploy:"
printf '  ./scripts/deploy.sh %s\n' "$TAG"
