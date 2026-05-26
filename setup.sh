#!/usr/bin/env bash
# ============================================================
# Safeguard Audit Plugin セットアップスクリプト (v1.1.0)
# ============================================================
# 使い方:
#   1. safeguard-audit.conf を編集
#   2. このスクリプトを実行: bash setup.sh
#   3. openclaw gateway restart
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF_FILE="$SCRIPT_DIR/safeguard-audit.conf"
EXT_DIR="$HOME/.openclaw/extensions/safeguard-audit"
CONFIG_FILE="$HOME/.openclaw/openclaw.json"

# --- .conf 読み込み ---
if [[ ! -f "$CONF_FILE" ]]; then
    echo "ERROR: $CONF_FILE が見つかりません"
    exit 1
fi

# .conf から読み込み（コメント行と空行を除外）
while IFS='=' read -r key value; do
    key=$(echo "$key" | xargs)
    value=$(echo "$value" | xargs)
    [[ -z "$key" || "$key" == \#* ]] && continue
    [[ -z "$value" ]] && continue
    export "$key=$value"
done < "$CONF_FILE"

# Apply defaults for missing values
: "${SAFEGUARD_PROVIDER:=nvidia-nim}"
: "${SAFEGUARD_MODEL:=nvidia/nemotron-content-safety-reasoning-4b}"
: "${SAFEGUARD_API_URL:=}"
: "${SAFEGUARD_API_KEY_ENV:=NVIDIA_API_KEY}"
: "${SAFEGUARD_TIMEOUT_MS:=10000}"
: "${SAFEGUARD_FAIL_BEHAVIOR:=open}"
: "${SAFEGUARD_MAX_TOKENS:=1024}"
: "${SAFEGUARD_TEMPERATURE:=0.1}"
: "${FALLBACK_ENABLED:=true}"
: "${FALLBACK_PROVIDER:=openrouter}"
: "${FALLBACK_MODEL:=openai/gpt-oss-safeguard-20b}"
: "${FALLBACK_API_URL:=}"
: "${FALLBACK_API_KEY_ENV:=OPENROUTER_API_KEY}"
: "${FALLBACK_ACTIVATE_DURATION:=600}"
: "${CONTEXT_TURNS:=5}"
: "${CONTEXT_MAX_CHARS_PER_MESSAGE:=800}"
: "${CONTEXT_MAX_TOTAL_CHARS:=4000}"
: "${FILTER_MODE:=whitelist}"
: "${FILTER_AGENTS:=main}"
: "${REJECT_THRESHOLD:=2}"
: "${REJECT_WINDOW:=5}"
: "${REJECT_FALLBACK_MODE:=resume}"
: "${REJECT_FALLBACK_MODEL:=z-ai/glm-5.1}"
: "${REJECT_APPROVAL_TIMEOUT_MS:=60000}"
: "${REJECT_APPROVAL_TIMEOUT_BEHAVIOR:=deny}"
: "${RUNAWAY_THRESHOLD:=10}"
: "${RUNAWAY_INTERVAL:=5}"

: "${EMERGENCY_ENABLED:=false}"
: "${EMERGENCY_ABORT_COUNT:=3}"
: "${EMERGENCY_WINDOW:=300}"
: "${EMERGENCY_ACTION:=gateway}"
: "${AUDIT_LOG_FILE:=safeguard-audit.jsonl}"
: "${AUDIT_LOG_ALL:=false}"
: "${AUDIT_MAX_LOG_SIZE_MB:=10}"

echo "=== Safeguard Audit Plugin セットアップ (v1.1.0) ==="
echo ""
echo "設定内容:"
echo "  Provider:       $SAFEGUARD_PROVIDER"
echo "  Model:          $SAFEGUARD_MODEL"
echo "  API URL:        ${SAFEGUARD_API_URL:-(プロバイダデフォルト)}"
echo "  API Key Env:    $SAFEGUARD_API_KEY_ENV"
echo "  Timeout:        ${SAFEGUARD_TIMEOUT_MS}ms"
echo "  Fail:           $SAFEGUARD_FAIL_BEHAVIOR"
echo "  MaxTokens:      $SAFEGUARD_MAX_TOKENS"
echo "  Temperature:    $SAFEGUARD_TEMPERATURE"
echo "  Fallback:       enabled=$FALLBACK_ENABLED provider=$FALLBACK_PROVIDER model=$FALLBACK_MODEL"
echo "  Context:        turns=$CONTEXT_TURNS maxChars/msg=$CONTEXT_MAX_CHARS_PER_MESSAGE maxTotal=$CONTEXT_MAX_TOTAL_CHARS"
echo "  Filter:         $FILTER_MODE agents=[$FILTER_AGENTS]"
echo "  Rejection:      threshold=$REJECT_THRESHOLD window=$REJECT_WINDOW mode=$REJECT_FALLBACK_MODE"
echo "  Fallback model: $REJECT_FALLBACK_MODEL"
echo "  Runaway:        threshold=$RUNAWAY_THRESHOLD interval=$RUNAWAY_INTERVAL"
echo "  Emergency:      enabled=$EMERGENCY_ENABLED abortCount=$EMERGENCY_ABORT_COUNT window=${EMERGENCY_WINDOW}s action=$EMERGENCY_ACTION"
echo "  Log:            $AUDIT_LOG_FILE (all=$AUDIT_LOG_ALL, maxSize=${AUDIT_MAX_LOG_SIZE_MB}MB)"
echo ""

# --- 1. プラグインファイルをデプロイ ---
echo "[1/3] プラグインファイルをデプロイ..."
mkdir -p "$EXT_DIR"
# Skip copy if source and dest are the same file
if [[ "$SCRIPT_DIR" != "$EXT_DIR" ]]; then
    cp "$SCRIPT_DIR/index.ts" "$EXT_DIR/"
    cp "$SCRIPT_DIR/openclaw.plugin.json" "$EXT_DIR/"
    echo "  → $EXT_DIR/"
else
    echo "  → (files already in place)"
fi

# --- 2. agent 配列を構築 ---
if [[ -n "$FILTER_AGENTS" ]]; then
    AGENT_JSON=$(python3 -c "
import json, sys
agents = [a.strip() for a in sys.argv[1].split(',') if a.strip()]
print(json.dumps(agents))
" "$FILTER_AGENTS")
else
    AGENT_JSON="[]"
fi

# --- 3. openclaw.json を更新 ---
echo "[2/3] openclaw.json を更新..."

python3 -c "
import json, sys, os

config_file = sys.argv[1]

# Safeguard
provider = sys.argv[2]
model = sys.argv[3]
api_url = sys.argv[4]
api_key_env = sys.argv[5]
timeout_ms = int(sys.argv[6])
fail_behavior = sys.argv[7]
max_tokens = int(sys.argv[8])
temperature = float(sys.argv[9])

# Fallback
fb_enabled = sys.argv[10] == 'true'
fb_provider = sys.argv[11]
fb_model = sys.argv[12]
fb_api_url = sys.argv[13]
fb_api_key_env = sys.argv[14]
fb_duration = int(sys.argv[15])

# Context
ctx_turns = int(sys.argv[16])
ctx_max_chars_msg = int(sys.argv[17])
ctx_max_total = int(sys.argv[18])

# Filter
filter_mode = sys.argv[19]
filter_agents = json.loads(sys.argv[20])

# Rejection
reject_threshold = int(sys.argv[21])
reject_window = int(sys.argv[22])
fallback_mode = sys.argv[23]
fallback_model = sys.argv[24]
approval_timeout = int(sys.argv[25])
approval_timeout_behavior = sys.argv[26]

# Runaway
runaway_threshold = int(sys.argv[27])
runaway_interval = int(sys.argv[28])

# Emergency
emergency_enabled = sys.argv[29] == 'true'
emergency_abort_count = int(sys.argv[30])
emergency_window = int(sys.argv[31])
emergency_action = sys.argv[32]

# Audit
log_file = sys.argv[33]
log_all = sys.argv[34] == 'true'
max_log_size = int(sys.argv[35])

# 読み込み
with open(config_file) as f:
    config = json.load(f)

# plugins セクション確保
plugins = config.setdefault('plugins', {})

# allow に追加
allow = plugins.setdefault('allow', [])
if 'safeguard-audit' not in allow:
    allow.append('safeguard-audit')

# entries に追加
entries = plugins.setdefault('entries', {})
entry = entries.setdefault('safeguard-audit', {})
entry['enabled'] = True
entry['hooks'] = {
    'allowConversationAccess': True,
    'timeoutMs': 20000
}

# config セクション
cfg = entry.setdefault('config', {})

# safeguard
sg = cfg.setdefault('safeguard', {})
sg['enabled'] = True
sg['provider'] = provider
sg['model'] = model
if api_url:
    sg['apiUrl'] = api_url
sg['apiKeyEnv'] = api_key_env
sg['timeoutMs'] = timeout_ms
sg['failBehavior'] = fail_behavior
sg['maxTokens'] = max_tokens
sg['temperature'] = temperature

# fallback
fb = cfg.setdefault('fallback', {})
fb['enabled'] = fb_enabled
fb['provider'] = fb_provider
fb['model'] = fb_model
if fb_api_url:
    fb['apiUrl'] = fb_api_url
fb['apiKeyEnv'] = fb_api_key_env
fb['activateDuration'] = fb_duration

# context
ctx = cfg.setdefault('context', {})
ctx['turns'] = ctx_turns
ctx['maxCharsPerMessage'] = ctx_max_chars_msg
ctx['maxTotalChars'] = ctx_max_total

# sessionFilter
sf = cfg.setdefault('sessionFilter', {})
sf['mode'] = filter_mode
sf['agents'] = filter_agents

# rejection
rj = cfg.setdefault('rejection', {})
rj['threshold'] = reject_threshold
rj['window'] = reject_window
rj['fallbackMode'] = fallback_mode
if fallback_model:
    rj['fallbackModel'] = fallback_model
rj['approvalTimeoutMs'] = approval_timeout
rj['approvalTimeoutBehavior'] = approval_timeout_behavior

# runaway
rwd = cfg.setdefault('runaway', {})
rwd['enabled'] = runaway_threshold > 0
rwd['threshold'] = runaway_threshold
rwd['interval'] = runaway_interval

# emergencyShutdown
esd = cfg.setdefault('emergencyShutdown', {})
esd['enabled'] = emergency_enabled
esd['abortCount'] = emergency_abort_count
esd['window'] = emergency_window
esd['action'] = emergency_action

# audit
au = cfg.setdefault('audit', {})
au['logFile'] = log_file
au['logAllCalls'] = log_all
au['maxLogSizeMb'] = max_log_size

# 書き込み
with open(config_file, 'w') as f:
    json.dump(config, f, indent=2, ensure_ascii=False)

print('  → openclaw.json 更新完了')
" "$CONFIG_FILE" \
    "$SAFEGUARD_PROVIDER" \
    "$SAFEGUARD_MODEL" \
    "$SAFEGUARD_API_URL" \
    "$SAFEGUARD_API_KEY_ENV" \
    "$SAFEGUARD_TIMEOUT_MS" \
    "$SAFEGUARD_FAIL_BEHAVIOR" \
    "$SAFEGUARD_MAX_TOKENS" \
    "$SAFEGUARD_TEMPERATURE" \
    "$FALLBACK_ENABLED" \
    "$FALLBACK_PROVIDER" \
    "$FALLBACK_MODEL" \
    "$FALLBACK_API_URL" \
    "$FALLBACK_API_KEY_ENV" \
    "$FALLBACK_ACTIVATE_DURATION" \
    "$CONTEXT_TURNS" \
    "$CONTEXT_MAX_CHARS_PER_MESSAGE" \
    "$CONTEXT_MAX_TOTAL_CHARS" \
    "$FILTER_MODE" \
    "$AGENT_JSON" \
    "$REJECT_THRESHOLD" \
    "$REJECT_WINDOW" \
    "$REJECT_FALLBACK_MODE" \
    "$REJECT_FALLBACK_MODEL" \
    "$REJECT_APPROVAL_TIMEOUT_MS" \
    "$REJECT_APPROVAL_TIMEOUT_BEHAVIOR" \
    "$RUNAWAY_THRESHOLD" \
    "$RUNAWAY_INTERVAL" \
    "$EMERGENCY_ENABLED" \
    "$EMERGENCY_ABORT_COUNT" \
    "$EMERGENCY_WINDOW" \
    "$EMERGENCY_ACTION" \
    "$AUDIT_LOG_FILE" \
    "$AUDIT_LOG_ALL" \
    "$AUDIT_MAX_LOG_SIZE_MB"

echo ""
echo "[3/3] 完了！"
echo ""
echo "次のコマンドで Gateway を再起動してください:"
echo ""
echo "  openclaw gateway restart"
echo ""
