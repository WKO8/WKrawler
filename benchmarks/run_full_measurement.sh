#!/usr/bin/env bash
# Runs, in order and in a single command, every test and measurement for the final article.
# Usage: bash benchmarks/run_full_measurement.sh [REPS]      (default REPS=30)
# Output: measurements/<UTC timestamp>/  (nothing is written outside it, besides ~/.cache).
set -u
cd "$(dirname "$0")/.."
REPS="${1:-30}"
PY=".venv/bin/python"
OUT="measurements/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
LOG="$OUT/run.log"
exec > >(tee -a "$LOG") 2>&1

step() { echo; echo "=== [$(date -u +%H:%M:%S)] $* ==="; }

step "0. Ambiente"
{
  echo "date_utc: $(date -u +%FT%TZ)"
  echo "kernel: $(uname -srv)"
  echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2-)  cores: $(nproc)"
  echo "mem_total_kb: $(grep MemTotal /proc/meminfo | awk '{print $2}')"
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  echo "loadavg: $(cat /proc/loadavg)"
  echo "python: $($PY --version 2>&1)"
  echo "git_head: $(git rev-parse --short HEAD) dirty_files: $(git status --porcelain | wc -l)"
  echo "openssl: $(openssl version)"
  echo "curl: $(curl --version | head -1)"
  $PY -c "import importlib.metadata as m;print('playwright:',m.version('playwright'))" 2>&1
  echo "--- top 15 processes by CPU at start ---"
  ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -16
} | tee "$OUT/environment.txt"

step "1. Conectividade com a TSA da DigiCert"
if ! curl -sS -m 15 -o /dev/null -w "HTTP %{http_code}\n" -X POST -H 'Content-Type: application/timestamp-query' --data-binary @/dev/null http://timestamp.digicert.com; then
  echo "[!] TSA inacessível. Verifique a rede e rode de novo."; exit 3
fi

step "2. Suíte de testes (pytest)"
$PY -m pytest -q -p no:cacheprovider 2>&1 | tee "$OUT/pytest.txt" | tail -8

step "3. Benchmark do FEWK por classe (cURL e SPA) e baseline só com regex"
export WKRAWLER_REPORT_DIR="$OUT"
$PY -m benchmarks.metrics.benchmark_runner 2>&1 | tail -5
$PY -m benchmarks.metrics.baseline_runner 2>&1 | tail -5
unset WKRAWLER_REPORT_DIR

step "4a. Tempo e memória com TSA real (DigiCert), $REPS repetições por motor, configuração operacional (jitter ligado)"
echo "Não use o computador durante esta etapa."
$PY -m benchmarks.metrics.timing_runner --out "$OUT/timing" --reps "$REPS" --warmup 3 --tsa-url http://timestamp.digicert.com --load-threshold 1.5 --pause 5 --jitter on
echo "timing exit code: $?"

step "4b. Tempo e memória em modo de benchmark (jitter desligado), $REPS repetições por motor"
echo "Mesmo código e corpus; só o atraso anti-bloqueio é suprimido, para comparar a coleta com Wget, Scrapy e Browsertrix."
$PY -m benchmarks.metrics.timing_runner --out "$OUT/timing_nojitter" --reps "$REPS" --warmup 3 --tsa-url http://timestamp.digicert.com --load-threshold 1.5 --pause 5 --jitter off
echo "timing (sem jitter) exit code: $?"

step "5. Comparação com outras ferramentas (Wget, Scrapy, Browsertrix, bulk_extractor), $REPS repetições"
CPY=".venv-compare/bin/python"
if [ ! -x "$CPY" ] || ! docker image inspect webrecorder/browsertrix-crawler:latest wk-bulk-extractor >/dev/null 2>&1; then
  echo "[!] Faltam o .venv-compare ou as imagens Docker. Crie o .venv-compare, construa as imagens Docker (benchmarks/compare/) e baixe webrecorder/browsertrix-crawler. Pulando."
else
  $CPY -m benchmarks.metrics.compare_runner --out "$OUT/compare" --reps "$REPS" --warmup 3 --pause 5 --load-threshold 1.5
  echo "compare exit code: $?"
  step "6. Gráficos"
  $CPY -m benchmarks.metrics.charts --run "$OUT"
fi

step "7. Ambiente ao final"
{ echo "loadavg: $(cat /proc/loadavg)"; echo "date_utc: $(date -u +%FT%TZ)"; } | tee "$OUT/environment_end.txt"

step "Concluído"
echo "Dados em: $OUT"
echo "Resumo:   $OUT/timing/summary.md"
