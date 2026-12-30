#!/bin/sh
# ─────────────────────────────────────────────────────────────────────────────
# kapadia-speed - network speed test via curl
#
# Matches https://kapadia.org/speed/ in methodology, theme, and layout.
# Requires: curl, awk, dd  (pre-installed on macOS and most Linux distros)
# Usage:    sh kapadia-speed.sh [--no-color]
# Source:   https://kapadia.org/speed/
# ─────────────────────────────────────────────────────────────────────────────

set -u

HOST='https://speed.cloudflare.com'
REFERER='https://kapadia.org/'
INFO_URL='https://kapadia.org/api/info'

PINGS=20
SLOW_PINGS=10
WARMUP=3
STREAMS=6
PHASE_MS=10000
MIN_PHASE_MS=4500
CONVERGE_STEP_MS=500
CONVERGE_WINDOW=4
CONVERGE_TOLERANCE=0.04
GRACE_MS=10000
DL_STEADY_BYTES=26214400  # 25 MB per steady download request on a warm connection
DL_STEADY_COUNT=40        # up to ~1 GB per stream (~6 GB across 6 streams)
UL_STEADY_COUNT=36        # up to ~288 MB per stream (~1.7 GB across 6 streams)

NO_COLOR_FLAG=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)
      printf "Usage: sh kapadia-speed.sh [--no-color]\n"
      exit 0 ;;
    --no-color)
      NO_COLOR_FLAG=1 ;;
    *)
      printf "error: unknown option: %s\n" "$1" >&2
      exit 1 ;;
  esac
  shift
done

for dep in curl awk dd; do
  command -v "$dep" >/dev/null 2>&1 || {
    printf "error: '%s' is required but not found.\n" "$dep" >&2
    exit 1
  }
done

# ── Theme (matches kapadia.org dark ramp: amber -> orange -> crimson, green) ──
IS_TTY=0
if [ -t 1 ]; then
  IS_TTY=1
fi

RST=''; BOLD=''; REV=''
C_AMBER=''; C_ORANGE=''; C_CRIMSON=''; C_GREEN=''; C_DIM=''

if [ "$IS_TTY" -eq 1 ] && [ -z "${NO_COLOR:-}" ] && [ "$NO_COLOR_FLAG" -eq 0 ]; then
  RST='\033[0m'
  BOLD='\033[1m'
  REV='\033[7m'
  case "${COLORTERM:-}" in
    truecolor|24bit)
      C_AMBER='\033[38;2;236;134;23m'
      C_ORANGE='\033[38;2;226;97;26m'
      C_CRIMSON='\033[38;2;240;80;60m'
      C_GREEN='\033[38;2;61;220;132m'
      C_DIM='\033[38;2;155;147;140m' ;;
    *)
      case "${TERM:-}" in
        *256color*)
          C_AMBER='\033[38;5;214m'
          C_ORANGE='\033[38;5;202m'
          C_CRIMSON='\033[38;5;203m'
          C_GREEN='\033[38;5;78m'
          C_DIM='\033[38;5;246m' ;;
        *)
          C_AMBER='\033[33m'
          C_ORANGE='\033[33m'
          C_CRIMSON='\033[31m'
          C_GREEN='\033[32m'
          C_DIM='\033[2m' ;;
      esac ;;
  esac
fi

TERM_COLS=80
LABEL_W=20
BAR_W=20

update_layout() {
  TERM_COLS=80
  if [ "$IS_TTY" -eq 1 ]; then
    sz=$(stty size </dev/tty 2>/dev/null || true)
    c="${sz#* }"
    if [ -z "$c" ] || [ "$c" = "$sz" ]; then
      c="${COLUMNS:-}"
    fi
    if [ -z "$c" ] && command -v tput >/dev/null 2>&1; then
      c=$(tput cols </dev/tty 2>/dev/null || true)
    fi
    case "$c" in
      ''|*[!0-9]*) ;;
      *) [ "$c" -gt 0 ] && TERM_COLS="$c" ;;
    esac
  fi
  if [ "$TERM_COLS" -ge 50 ]; then
    LABEL_W=20
    BAR_W=20
  else
    LABEL_W=14
    BAR_W=$((TERM_COLS - LABEL_W - 9))
    [ "$BAR_W" -lt 6 ] && BAR_W=6
    [ "$BAR_W" -gt 20 ] && BAR_W=20
  fi
}

line_rows() {
  len="$1"
  if [ "$IS_TTY" -eq 1 ] && [ "$TERM_COLS" -gt 0 ] && [ "$len" -gt "$TERM_COLS" ]; then
    printf '%d' $(( (len - 1) / TERM_COLS + 1 ))
  else
    printf '1'
  fi
}

update_layout

# ── Portable millisecond clock ────────────────────────────────────────────────
TIME_MODE=sec
case "$(date +%s%3N 2>/dev/null || true)" in
  *[!0-9]*|'')
    if command -v perl >/dev/null 2>&1; then
      TIME_MODE=perl
    elif command -v python3 >/dev/null 2>&1; then
      TIME_MODE=py
    fi ;;
  *)
    TIME_MODE=date ;;
esac

now_ms() {
  case "$TIME_MODE" in
    date) date +%s%3N ;;
    perl) perl -MTime::HiRes=time -e 'printf "%.0f\n", time*1000' ;;
    py)   python3 -c 'import time; print(int(time.time()*1000))' ;;
    *)    printf '%s000\n' "$(date +%s)" ;;
  esac
}

# ── State ─────────────────────────────────────────────────────────────────────
tmpdir=$(mktemp -d)
PIDS=''
DRAWN_LINES=0

STATUS='testing ping...'
STATUS_ERR=0
FINISHED=0

INFO_LOADED=0
INFO_IP=''
INFO_NET=''
INFO_LOC=''
INFO_COLO=''

PING_VAL=''
PING_PROG='0'
DOWN_VAL=''
DOWN_PROG='0'
UP_VAL=''
UP_PROG='0'
JITTER_VAL=''
LOSS_VAL=''
EDGE_VAL=''
TTFB_VAL=''
DNS_VAL=''
TLS_VAL=''

kill_workers() {
  if [ -n "$PIDS" ]; then
    # shellcheck disable=SC2086
    kill $PIDS 2>/dev/null || true
    # shellcheck disable=SC2086
    wait $PIDS 2>/dev/null || true
    PIDS=''
  fi
}

cleanup() {
  kill_workers
  [ "$IS_TTY" -eq 1 ] && printf '\033[?25h'
  rm -rf "$tmpdir"
}

on_interrupt() {
  kill_workers
  STATUS='stopped'
  STATUS_ERR=0
  draw 1
  exit 130
}

trap cleanup EXIT
trap on_interrupt INT TERM

# ── Formatting & rating helpers (exact thresholds from speed.js) ──────────────
rate_info() {
  awk -v kind="$1" -v val="$2" 'BEGIN {
    v = val + 0
    if (kind == "download") {
      cls = (v >= 100) ? "good" : (v >= 25) ? "mid" : "bad"
      tag = (v >= 500) ? "BLAZING" : (v >= 100) ? "FAST" : (v >= 25) ? "FAIR" : "SLOW"
    } else if (kind == "upload") {
      cls = (v >= 50) ? "good" : (v >= 10) ? "mid" : "bad"
      tag = (v >= 250) ? "BLAZING" : (v >= 50) ? "FAST" : (v >= 10) ? "FAIR" : "SLOW"
    } else if (kind == "ping") {
      cls = (v <= 30) ? "good" : (v <= 80) ? "mid" : "bad"
      tag = (v <= 15) ? "BLAZING" : (v <= 30) ? "FAST" : (v <= 80) ? "FAIR" : "SLOW"
    } else if (kind == "jitter") {
      cls = (v <= 10) ? "good" : (v <= 30) ? "mid" : "bad"
      tag = (v <= 10) ? "GOOD" : (v <= 30) ? "FAIR" : "POOR"
    } else if (kind == "loss") {
      cls = (v == 0) ? "good" : (v <= 2) ? "mid" : "bad"
      tag = (v == 0) ? "GOOD" : (v <= 2) ? "FAIR" : "POOR"
    }
    print cls, tag
  }'
}

color_for() {
  case "$1" in
    good) printf '%s' "$C_GREEN" ;;
    mid)  printf '%s' "$C_ORANGE" ;;
    bad)  printf '%s' "$C_CRIMSON" ;;
    *)    printf '' ;;
  esac
}

fmt_ms() {
  awk -v v="$1" 'BEGIN {
    n = v + 0
    if (n < 1) printf "<1 ms"
    else printf "%.0f ms", n
  }'
}

fmt_speed() {
  awk -v v="$1" 'BEGIN {
    n = v + 0
    if (n < 1) printf "%.2f Mbps", n
    else printf "%.1f Mbps", n
  }'
}

fmt_bar() {
  awk -v p="$1" -v w="$BAR_W" 'BEGIN {
    r = p + 0
    if (r < 0) r = 0
    if (r > 1) r = 1
    f = int(r * w + 0.5)
    pct = int(r * 100 + 0.5)
    filled = ""; empty = ""
    for (i = 0; i < f; i++) filled = filled "█"
    for (i = f; i < w; i++) empty = empty "░"
    printf "%s|%s|%d", filled, empty, pct
  }'
}

load_info() {
  [ "$INFO_LOADED" -eq 1 ] && return
  [ -s "$tmpdir/info.done" ] || return
  INFO_LOADED=1
  [ -s "$tmpdir/info.json" ] || return
  parsed=$(awk '
    function getstr(s, k,   pat, m) {
      pat = "\"" k "\"[[:space:]]*:[[:space:]]*\"([^\"]*)\""
      if (match(s, pat)) {
        m = substr(s, RSTART, RLENGTH)
        sub("^[^\"]*\"[^\"]*\"[[:space:]]*:[[:space:]]*\"", "", m)
        sub("\"$", "", m)
        return m
      }
      return ""
    }
    function getnum(s, k,   pat, m) {
      pat = "\"" k "\"[[:space:]]*:[[:space:]]*[0-9]+"
      if (match(s, pat)) {
        m = substr(s, RSTART, RLENGTH)
        sub("^.*:[[:space:]]*", "", m)
        return m
      }
      return ""
    }
    {
      ip = getstr($0, "ipv4")
      if (ip == "") ip = getstr($0, "ipv6")
      org = getstr($0, "asOrganization")
      if (org == "") org = getnum($0, "asn")
      city = getstr($0, "city")
      country = getstr($0, "country")
      loc = city
      if (city != "" && country != "") loc = city ", " country
      else if (country != "") loc = country
      colo = getstr($0, "colo")
      gsub(/\|/, "", org); gsub(/\|/, "", loc)
      printf "%s|%s|%s|%s\n", ip, org, loc, colo
    }
  ' "$tmpdir/info.json")
  IFS='|' read -r INFO_IP INFO_NET INFO_LOC INFO_COLO <<EOF
$parsed
EOF
}

# ── TUI Renderer (matches kapadia.org/speed/ kv layout) ───────────────────────
fmt_badge() {
  # $1=color $2=label
  if [ -n "$REV" ]; then
    printf "${1}${BOLD}${REV} %s ${RST}" "$2"
  else
    printf "[%s]" "$2"
  fi
}

print_meter() {
  label="$1"; kind="$2"; raw="$3"; text="$4"; prog="$5"; bcol="$6"
  if [ -z "$text" ]; then
    printf "${C_DIM}%-${LABEL_W}s${RST}  ${C_DIM}waiting...${RST}\n" "$label"
    vis=$((LABEL_W + 2 + 10))
  else
    ri=$(rate_info "$kind" "$raw")
    cls="${ri%% *}"
    badge="${ri#* }"
    col=$(color_for "$cls")
    printf "${C_DIM}%-${LABEL_W}s${RST}  ${col}${BOLD}%s${RST} %s\n" "$label" "$text" "$(fmt_badge "$col" "$badge")"
    vis=$((LABEL_W + 2 + ${#text} + 1 + ${#badge} + 2))
  fi
  n=$((n + $(line_rows "$vis")))
  bp=$(fmt_bar "$prog")
  IFS='|' read -r b_filled b_empty b_pct <<EOF
$bp
EOF
  printf "%-${LABEL_W}s  ${C_DIM}[${RST}${bcol}%s${RST}${C_DIM}%s] %d%%${RST}\n" "" "$b_filled" "$b_empty" "$b_pct"
  bvis=$((LABEL_W + 2 + 1 + BAR_W + 3 + ${#b_pct}))
  n=$((n + $(line_rows "$bvis")))
}

print_rated() {
  label="$1"; kind="$2"; raw="$3"; text="$4"; is_bold="$5"
  ri=$(rate_info "$kind" "$raw")
  cls="${ri%% *}"
  badge="${ri#* }"
  col=$(color_for "$cls")
  b=''; [ "$is_bold" -eq 1 ] && b="$BOLD"
  printf "${C_DIM}%-${LABEL_W}s${RST}  ${col}${b}%s${RST} %s\n" "$label" "$text" "$(fmt_badge "$col" "$badge")"
  vis=$((LABEL_W + 2 + ${#text} + 1 + ${#badge} + 2))
  n=$((n + $(line_rows "$vis")))
}

print_kv() {
  printf "${C_DIM}%-${LABEL_W}s${RST}  %s\n" "$1" "$2"
  l_len=${#1}
  [ "$l_len" -lt "$LABEL_W" ] && l_len="$LABEL_W"
  vis=$((l_len + 2 + ${#2}))
  n=$((n + $(line_rows "$vis")))
}

draw() {
  force="${1:-0}"
  load_info
  if [ "$IS_TTY" -eq 0 ] && [ "$force" -eq 0 ]; then
    return
  fi

  if [ "$IS_TTY" -eq 1 ] && [ "$DRAWN_LINES" -gt 0 ]; then
    printf '\033[%dA\r\033[J' "$DRAWN_LINES"
  fi

  update_layout

  n=0
  if [ "$STATUS_ERR" -eq 1 ]; then
    printf "${C_CRIMSON}%s${RST}\n\n" "$STATUS"
  else
    printf "${C_DIM}%s${RST}\n\n" "$STATUS"
  fi
  n=$((n + $(line_rows "${#STATUS}") + 1))

  if [ -n "$INFO_IP" ]; then
    print_kv "ip" "$INFO_IP"
  fi

  p_txt=''
  [ -n "$PING_VAL" ] && p_txt=$(awk -v v="$PING_VAL" 'BEGIN { printf "%.0f ms", v + 0 }')
  print_meter "ping" "ping" "$PING_VAL" "$p_txt" "$PING_PROG" "$C_AMBER"

  d_txt=''
  [ -n "$DOWN_VAL" ] && d_txt=$(fmt_speed "$DOWN_VAL")
  print_meter "download" "download" "$DOWN_VAL" "$d_txt" "$DOWN_PROG" "$C_ORANGE"

  u_txt=''
  [ -n "$UP_VAL" ] && u_txt=$(fmt_speed "$UP_VAL")
  print_meter "upload" "upload" "$UP_VAL" "$u_txt" "$UP_PROG" "$C_CRIMSON"

  if [ -n "$JITTER_VAL" ]; then
    j_txt=$(awk -v v="$JITTER_VAL" 'BEGIN { printf "%.1f ms", v + 0 }')
    print_rated "jitter" "jitter" "$JITTER_VAL" "$j_txt" 1
  fi

  if [ -n "$LOSS_VAL" ]; then
    l_txt=$(awk -v v="$LOSS_VAL" 'BEGIN { printf "%.1f%%", v + 0 }')
    print_rated "packet loss" "loss" "$LOSS_VAL" "$l_txt" 0
  fi

  edge_show="$EDGE_VAL"
  [ -z "$edge_show" ] && [ "$FINISHED" -eq 1 ] && edge_show="$INFO_COLO"
  if [ -n "$edge_show" ]; then
    print_kv "test server" "$edge_show"
  fi

  if [ -n "$TTFB_VAL" ]; then
    print_kv "first byte (ttfb)" "$(fmt_ms "$TTFB_VAL")"
  fi

  if [ -n "$DNS_VAL" ]; then
    print_kv "dns lookup" "$(fmt_ms "$DNS_VAL")"
  fi

  if [ -n "$TLS_VAL" ]; then
    print_kv "encryption (tls)" "$(fmt_ms "$TLS_VAL")"
  fi

  if [ "$FINISHED" -eq 1 ] && [ -n "$INFO_NET" ]; then
    print_kv "network" "$INFO_NET"
  fi

  if [ "$FINISHED" -eq 1 ] && [ -n "$INFO_LOC" ]; then
    print_kv "location" "$INFO_LOC"
  fi

  DRAWN_LINES="$n"
}

fail() {
  kill_workers
  STATUS="error: $1"
  STATUS_ERR=1
  draw 1
  exit 1
}

# ── Steady-state throughput math (matches uploadRate / steadyRate in speed.js) ─
calc_rate() {
  awk '
    NF == 4 && $4 > 0 {
      n++
      w[n] = $1; s[n] = $2 + 0; e[n] = $3 + 0; b[n] = $4 + 0
      if (n == 1 || s[n] < first) first = s[n]
      if (n == 1 || e[n] > last)  last  = e[n]
      if (!(w[n] in wfirst) || s[n] < wfirst[w[n]]) wfirst[w[n]] = s[n]
      if (!(w[n] in wlast)  || e[n] > wlast[w[n]])  wlast[w[n]]  = e[n]
    }
    END {
      if (n == 0) exit
      span = last - first
      if (span <= 0) exit
      from = first
      if (span >= 3000) {
        warm = span * 0.25
        if (warm > 2000) warm = 2000
        if (last - (first + warm) >= 500) from = first + warm
      }
      steady_span = last - from
      total_mbps = 0
      for (k in wlast) {
        wf = (wfirst[k] > from) ? wfirst[k] : from
        wt = wlast[k]
        wspan = wt - wf
        if (wspan <= 0) continue
        denom = (steady_span >= 1000 && wspan < steady_span * 0.5) ? steady_span : wspan
        if (denom < 200) continue
        wbytes = 0
        for (i = 1; i <= n; i++) {
          if (w[i] != k) continue
          dur = e[i] - s[i]
          if (dur <= 0) continue
          lo = (s[i] > wf) ? s[i] : wf
          hi = (e[i] < wt) ? e[i] : wt
          if (hi > lo) wbytes += b[i] * ((hi - lo) / dur)
        }
        if (wbytes > 0) total_mbps += (wbytes * 8) / denom / 1000
      }
      if (total_mbps > 0) printf "%.4f\n", total_mbps
    }
  ' "$1" 2>/dev/null
}

has_converged() {
  awk -v win="$CONVERGE_WINDOW" -v tol="$CONVERGE_TOLERANCE" '
    { a[++n] = $1 + 0 }
    END {
      if (n < win) exit 1
      sum = 0
      for (i = n - win + 1; i <= n; i++) {
        v = a[i]
        if (v <= 0) exit 1
        if (i == n - win + 1 || v < lo) lo = v
        if (i == n - win + 1 || v > hi) hi = v
        sum += v
      }
      exit ((hi - lo) / (sum / win) <= tol) ? 0 : 1
    }
  ' "$1" 2>/dev/null
}

# ── Startup header & background /api/info ─────────────────────────────────────
[ "$IS_TTY" -eq 1 ] && printf '\033[?25l'
printf "${C_AMBER}kapadia.org/speed${RST} ${C_DIM}\$${RST}\n"
printf "${C_DIM}# connects directly to speed.cloudflare.com, which sees your IP. nothing is logged by me.${RST}\n\n"

(
  curl -fsS --max-time 3 "$INFO_URL" > "$tmpdir/info.json" 2>/dev/null || true
  printf '1\n' > "$tmpdir/info.done"
) &

draw

# ─────────────────────────────────────────────────────────────────────────────
# Phase 1: Ping (up to 20 requests, 10 if >400ms, drop 3 warmup, -Server-Timing)
# ─────────────────────────────────────────────────────────────────────────────
rtt_file="$tmpdir/rtts"
: > "$rtt_file"
lost=0
ok_count=0
limit="$PINGS"
i=0

ping_stats() {
  awk -v warmup="$WARMUP" -v lost="$lost" '
    { a[++n] = $1 + 0 }
    END {
      if (n == 0) exit
      start = (n > warmup) ? warmup + 1 : 1
      m = 0
      for (i = start; i <= n; i++) {
        m++
        used[m] = a[i]
        sorted[m] = a[i]
      }
      for (i = 2; i <= m; i++) {
        k = sorted[i]; j = i - 1
        while (j >= 1 && sorted[j] > k) { sorted[j + 1] = sorted[j]; j-- }
        sorted[j + 1] = k
      }
      mid = int(m / 2)
      if (m % 2 == 1) ping = sorted[mid + 1]
      else ping = (sorted[mid] + sorted[mid + 1]) / 2
      dsum = 0
      for (i = 2; i <= m; i++) {
        d = used[i] - used[i - 1]
        if (d < 0) d = -d
        dsum += d
      }
      jitter = (m > 1) ? dsum / (m - 1) : 0
      loss = (lost / (n + lost)) * 100
      printf "%.4f %.4f %.4f\n", ping, jitter, loss
    }
  ' "$rtt_file"
}

ping_cfg="$tmpdir/ping_cfg"
ping_fifo="$tmpdir/ping_fifo"
{
  k=0
  while [ "$k" -lt "$PINGS" ]; do
    [ "$k" -gt 0 ] && printf 'next\n'
    printf 'http1.1\n'
    printf 'url = "%s/__down?bytes=0&r=%d"\n' "$HOST" "$k"
    printf 'referer = "%s"\n' "$REFERER"
    printf 'max-time = 5\n'
    printf 'dump-header = "%s/hdr_%d"\n' "$tmpdir" "$k"
    printf 'output = "/dev/null"\n'
    printf 'write-out = "%%{stderr}%%{http_code} %%{time_namelookup} %%{time_connect} %%{time_appconnect} %%{time_pretransfer} %%{time_starttransfer}\\n"\n'
    k=$((k + 1))
  done
} > "$ping_cfg"

mkfifo "$ping_fifo"
curl -fs -K "$ping_cfg" 2> "$ping_fifo" >/dev/null &
PIDS="$!"
last_draw=0

while IFS=' ' read -r code t_dns t_conn t_tls t_pre t_ttfb; do
  hdr="$tmpdir/hdr_$i"
  case "$code" in
    2*)
      if [ -z "$DNS_VAL" ]; then
        DNS_VAL=$(awk -v d="$t_dns" 'BEGIN { if (d+0 > 0) printf "%.3f", d * 1000 }')
      fi
      if [ -z "$TLS_VAL" ]; then
        TLS_VAL=$(awk -v c="$t_conn" -v a="$t_tls" 'BEGIN { if (a+0 > c+0 && c+0 > 0) printf "%.3f", (a - c) * 1000 }')
      fi
      if [ -z "$EDGE_VAL" ]; then
        EDGE_VAL=$(awk 'tolower($1) == "cf-ray:" {
          n = split($2, a, "-"); v = a[n]; gsub(/[[:space:]\r\n]/, "", v); print toupper(v); exit
        }' "$hdr")
      fi

      net_ms=$(awk -v pre="$t_pre" -v ttfb="$t_ttfb" '
        tolower($1) == "server-timing:" {
          line = tolower($0)
          if (match(line, /cfrequestduration;dur=[0-9.]+/)) {
            v = substr(line, RSTART, RLENGTH); sub(/^.*=/, "", v); req = v + 0; has_req = 1
          }
          if (match(line, /cfspeededge;dur=[0-9.]+/)) {
            v = substr(line, RSTART, RLENGTH); sub(/^.*=/, "", v); edge = v + 0
          }
          if (match(line, /cfspeedworker;dur=[0-9.]+/)) {
            v = substr(line, RSTART, RLENGTH); sub(/^.*=/, "", v); wrk = v + 0
          }
        }
        END {
          srv = has_req ? req : (edge + wrk)
          v = (ttfb - pre) * 1000 - srv
          if (v < 0.5) v = 0.5
          printf "%.4f", v
        }
      ' "$hdr")
      printf '%s\n' "$net_ms" >> "$rtt_file"
      ok_count=$((ok_count + 1))

      if [ "$i" -eq "$WARMUP" ]; then
        stats=$(ping_stats)
        # shellcheck disable=SC2086
        set -- $stats
        PING_VAL="$1"; JITTER_VAL="$2"
        is_slow=$(awk -v p="$PING_VAL" 'BEGIN { print (p + 0 > 400) ? 1 : 0 }')
        [ "$is_slow" -eq 1 ] && limit="$SLOW_PINGS"
      fi ;;
    ''|000)
      lost=$((lost + 1)) ;;
    *)
      kill_workers
      fail "ping test failed: speed.cloudflare.com returned ${code:-error}" ;;
  esac

  i=$((i + 1))
  [ "$i" -ge "$limit" ] && break
  now_p=$(now_ms)
  if [ $((now_p - last_draw)) -ge 100 ]; then
    last_draw="$now_p"
    if [ "$ok_count" -gt 0 ]; then
      stats=$(ping_stats)
      # shellcheck disable=SC2086
      set -- $stats
      PING_VAL="$1"; JITTER_VAL="$2"
    fi
    PING_PROG=$(awk -v a="$i" -v b="$limit" 'BEGIN { printf "%.4f", a / b }')
    draw
  fi
done < "$ping_fifo"
kill_workers

[ "$ok_count" -eq 0 ] && fail "ping test failed: could not reach speed.cloudflare.com"
stats=$(ping_stats)
# shellcheck disable=SC2086
set -- $stats
PING_VAL="$1"; JITTER_VAL="$2"; LOSS_VAL="$3"; PING_PROG='1'
draw

# ─────────────────────────────────────────────────────────────────────────────
# Phase 2: Download (6 parallel adaptive streams for 10 seconds, steady-state)
# ─────────────────────────────────────────────────────────────────────────────
STATUS='testing download...'
draw

dl_log="$tmpdir/dl.log"
: > "$dl_log"
dl_start=$(now_ms)

dl_worker() {
  wid="$1"
  cfg="$tmpdir/dl_cfg_${wid}"
  fifo="$tmpdir/dl_fifo_${wid}"
  max_s=$(((PHASE_MS + GRACE_MS) / 1000))
  cpid=''
  trap '[ -n "$cpid" ] && kill "$cpid" 2>/dev/null || true; exit 0' TERM INT

  # Staged ramp (256 KB -> 1 MB -> 4 MB -> 25 MB x N) over one warm curl connection.
  {
    n=0
    for sz in 262144 1048576 4194304; do
      [ "$n" -gt 0 ] && printf 'next\n'
      printf 'url = "%s/__down?bytes=%s&w=%s&r=%d"\n' "$HOST" "$sz" "$wid" "$n"
      printf 'http1.1\n'
      printf 'referer = "%s"\n' "$REFERER"
      printf 'max-time = %d\n' "$max_s"
      printf 'output = "/dev/null"\n'
      printf 'write-out = "%%{stderr}%%{http_code} %%{size_download} %%{time_pretransfer} %%{time_starttransfer} %%{time_total}\\n"\n'
      n=$((n + 1))
    done
    c=0
    while [ "$c" -lt "$DL_STEADY_COUNT" ]; do
      printf 'next\n'
      printf 'url = "%s/__down?bytes=%s&w=%s&r=%d"\n' "$HOST" "$DL_STEADY_BYTES" "$wid" "$n"
      printf 'http1.1\n'
      printf 'referer = "%s"\n' "$REFERER"
      printf 'max-time = %d\n' "$max_s"
      printf 'output = "/dev/null"\n'
      printf 'write-out = "%%{stderr}%%{http_code} %%{size_download} %%{time_pretransfer} %%{time_starttransfer} %%{time_total}\\n"\n'
      n=$((n + 1))
      c=$((c + 1))
    done
  } > "$cfg"

  mkfifo "$fifo"
  while [ ! -f "$tmpdir/stop_dl" ] && [ ! -s "$tmpdir/dl.err" ]; do
    curl -fs -K "$cfg" 2> "$fifo" >/dev/null &
    cpid=$!
    cur_ms=$(($(now_ms) - dl_start))
    [ "$cur_ms" -lt 0 ] && cur_ms=0
    got=0
    while IFS=' ' read -r code bytes t_pre t_ttfb t_tot; do
      [ -f "$tmpdir/stop_dl" ] && break
      case "$code" in
        2*)
          if [ "${bytes:-0}" -gt 0 ] 2>/dev/null; then
            row=$(awk -v cur="$cur_ms" -v pre="$t_pre" -v tot="$t_tot" -v b="$bytes" 'BEGIN {
              s = cur + pre * 1000
              e = cur + tot * 1000
              if (e <= s) e = s + 1
              printf "%.0f %.0f %s\n", s, e, b
            }')
            printf '%s %s\n' "$wid" "$row" >> "$dl_log"
            # shellcheck disable=SC2086
            set -- $row
            cur_ms="$2"
            got=1
          if [ ! -f "$tmpdir/ttfb" ]; then
            awk -v a="$t_pre" -v b="$t_ttfb" 'BEGIN { if (b+0 > a+0 && a+0 > 0) printf "%.3f\n", (b - a) * 1000 }' > "$tmpdir/ttfb"
          fi
          fi ;;
        ''|000) ;;
        *)
          printf '%s\n' "$code" > "$tmpdir/dl.err"
          break ;;
      esac
    done < "$fifo"
    kill "$cpid" 2>/dev/null || true
    wait "$cpid" 2>/dev/null || true
    cpid=''
    # Nothing came through, so the connection is down. Do not spin on it.
    [ "$got" -eq 1 ] || sleep 1
  done
}

PIDS=''
w=0
while [ "$w" -lt "$STREAMS" ]; do
  dl_worker "$w" &
  PIDS="$PIDS $!"
  w=$((w + 1))
done

dl_hist="$tmpdir/dl.hist"
: > "$dl_hist"
dl_last_check=0
dl_last_count=0

while :; do
  now=$(now_ms)
  elapsed=$((now - dl_start))
  DOWN_PROG=$(awk -v e="$elapsed" -v d="$PHASE_MS" 'BEGIN { p = e / d; if (p > 1) p = 1; printf "%.4f", p }')
  r=$(calc_rate "$dl_log")
  [ -n "$r" ] && DOWN_VAL="$r"
  if [ -z "$TTFB_VAL" ] && [ -s "$tmpdir/ttfb" ]; then
    TTFB_VAL=$(cat "$tmpdir/ttfb")
  fi
  draw

  if [ -s "$tmpdir/dl.err" ]; then
    fail "download test failed: speed.cloudflare.com returned $(cat "$tmpdir/dl.err")"
  fi
  if [ -n "$r" ] && [ "$elapsed" -ge 3000 ] && [ $((elapsed - dl_last_check)) -ge "$CONVERGE_STEP_MS" ]; then
    dl_count=$(wc -l < "$dl_log" 2>/dev/null || printf '0')
    dl_count=$((dl_count + 0))
    if [ "$dl_count" -ge "$STREAMS" ] && [ "$dl_count" -gt "$dl_last_count" ]; then
      dl_last_check="$elapsed"
      dl_last_count="$dl_count"
      printf '%s\n' "$r" >> "$dl_hist"
      if [ "$elapsed" -ge "$MIN_PHASE_MS" ] && has_converged "$dl_hist"; then
        break
      fi
    fi
  fi
  if [ "$elapsed" -ge "$PHASE_MS" ]; then
    if [ -s "$dl_log" ] || [ "$elapsed" -ge $((PHASE_MS + GRACE_MS)) ]; then
      break
    fi
  fi
  sleep 0.2
done

: > "$tmpdir/stop_dl"
kill_workers

[ -s "$tmpdir/dl.err" ] && fail "download test failed: speed.cloudflare.com returned $(cat "$tmpdir/dl.err")"
r=$(calc_rate "$dl_log")
[ -z "$r" ] && fail "download test failed: no data received"
DOWN_VAL="$r"
DOWN_PROG='1'
[ -z "$TTFB_VAL" ] && [ -s "$tmpdir/ttfb" ] && TTFB_VAL=$(cat "$tmpdir/ttfb")
draw

# ─────────────────────────────────────────────────────────────────────────────
# Phase 3: Upload (6 parallel adaptive streams for 10 seconds, steady-state)
# ─────────────────────────────────────────────────────────────────────────────
STATUS='testing upload...'
draw

ul_log="$tmpdir/ul.log"
: > "$ul_log"

# Pre-build reusable zero-filled payloads once (avoids per-chunk dd pipes).
dd if=/dev/zero of="$tmpdir/ul_64k"  bs=32768 count=2   2>/dev/null
dd if=/dev/zero of="$tmpdir/ul_256k" bs=32768 count=8   2>/dev/null
dd if=/dev/zero of="$tmpdir/ul_1m"   bs=32768 count=32  2>/dev/null
dd if=/dev/zero of="$tmpdir/ul_4m"   bs=32768 count=128 2>/dev/null
dd if=/dev/zero of="$tmpdir/ul_8m"   bs=32768 count=256 2>/dev/null

ul_start=$(now_ms)

ul_worker() {
  wid="$1"
  cfg="$tmpdir/ul_cfg_${wid}"
  fifo="$tmpdir/ul_fifo_${wid}"
  max_s=$(((PHASE_MS + GRACE_MS) / 1000))
  cpid=''
  trap '[ -n "$cpid" ] && kill "$cpid" 2>/dev/null || true; exit 0' TERM INT

  # Staged ramp (64 KB -> 256 KB -> 1 MB -> 4 MB -> 8 MB x N) over one warm curl connection.
  {
    n=0
    for f in ul_64k ul_256k ul_1m ul_4m; do
      [ "$n" -gt 0 ] && printf 'next\n'
      printf 'url = "%s/__up?w=%s&r=%d"\n' "$HOST" "$wid" "$n"
      printf 'http1.1\n'
      printf 'request = "POST"\n'
      printf 'referer = "%s"\n' "$REFERER"
      printf 'header = "Content-Type: application/octet-stream"\n'
      printf 'header = "Expect:"\n'
      printf 'data-binary = "@%s/%s"\n' "$tmpdir" "$f"
      printf 'max-time = %d\n' "$max_s"
      printf 'output = "/dev/null"\n'
      printf 'write-out = "%%{stderr}%%{http_code} %%{size_upload} %%{time_pretransfer} %%{time_total}\\n"\n'
      n=$((n + 1))
    done
    c=0
    while [ "$c" -lt "$UL_STEADY_COUNT" ]; do
      printf 'next\n'
      printf 'url = "%s/__up?w=%s&r=%d"\n' "$HOST" "$wid" "$n"
      printf 'http1.1\n'
      printf 'request = "POST"\n'
      printf 'referer = "%s"\n' "$REFERER"
      printf 'header = "Content-Type: application/octet-stream"\n'
      printf 'header = "Expect:"\n'
      printf 'data-binary = "@%s/ul_8m"\n' "$tmpdir"
      printf 'max-time = %d\n' "$max_s"
      printf 'output = "/dev/null"\n'
      printf 'write-out = "%%{stderr}%%{http_code} %%{size_upload} %%{time_pretransfer} %%{time_total}\\n"\n'
      n=$((n + 1))
      c=$((c + 1))
    done
  } > "$cfg"

  mkfifo "$fifo"
  while [ ! -f "$tmpdir/stop_ul" ] && [ ! -s "$tmpdir/ul.err" ]; do
    curl -fs -K "$cfg" 2> "$fifo" >/dev/null &
    cpid=$!
    cur_ms=$(($(now_ms) - ul_start))
    [ "$cur_ms" -lt 0 ] && cur_ms=0
    got=0
    while IFS=' ' read -r code bytes t_pre t_tot; do
      [ -f "$tmpdir/stop_ul" ] && break
      case "$code" in
        2*)
          if [ "${bytes:-0}" -gt 0 ] 2>/dev/null; then
            row=$(awk -v cur="$cur_ms" -v pre="$t_pre" -v tot="$t_tot" -v b="$bytes" 'BEGIN {
              s = cur + pre * 1000
              e = cur + tot * 1000
              if (e <= s) e = s + 1
              printf "%.0f %.0f %s\n", s, e, b
            }')
            printf '%s %s\n' "$wid" "$row" >> "$ul_log"
            # shellcheck disable=SC2086
            set -- $row
            cur_ms="$2"
            got=1
          fi ;;
        ''|000) ;;
        *)
          printf '%s\n' "$code" > "$tmpdir/ul.err"
          break ;;
      esac
    done < "$fifo"
    kill "$cpid" 2>/dev/null || true
    wait "$cpid" 2>/dev/null || true
    cpid=''
    # Nothing came through, so the connection is down. Do not spin on it.
    [ "$got" -eq 1 ] || sleep 1
  done
}

PIDS=''
w=0
while [ "$w" -lt "$STREAMS" ]; do
  ul_worker "$w" &
  PIDS="$PIDS $!"
  w=$((w + 1))
done

ul_hist="$tmpdir/ul.hist"
: > "$ul_hist"
ul_last_check=0
ul_last_count=0

while :; do
  now=$(now_ms)
  elapsed=$((now - ul_start))
  UP_PROG=$(awk -v e="$elapsed" -v d="$PHASE_MS" 'BEGIN { p = e / d; if (p > 1) p = 1; printf "%.4f", p }')
  r=$(calc_rate "$ul_log")
  [ -n "$r" ] && UP_VAL="$r"
  draw

  if [ -s "$tmpdir/ul.err" ]; then
    fail "upload test failed: speed.cloudflare.com returned $(cat "$tmpdir/ul.err")"
  fi
  if [ -n "$r" ] && [ "$elapsed" -ge 3000 ] && [ $((elapsed - ul_last_check)) -ge "$CONVERGE_STEP_MS" ]; then
    ul_count=$(wc -l < "$ul_log" 2>/dev/null || printf '0')
    ul_count=$((ul_count + 0))
    if [ "$ul_count" -ge "$STREAMS" ] && [ "$ul_count" -gt "$ul_last_count" ]; then
      ul_last_check="$elapsed"
      ul_last_count="$ul_count"
      printf '%s\n' "$r" >> "$ul_hist"
      if [ "$elapsed" -ge "$MIN_PHASE_MS" ] && has_converged "$ul_hist"; then
        break
      fi
    fi
  fi
  if [ "$elapsed" -ge "$PHASE_MS" ]; then
    if [ -s "$ul_log" ] || [ "$elapsed" -ge $((PHASE_MS + GRACE_MS)) ]; then
      break
    fi
  fi
  sleep 0.2
done

: > "$tmpdir/stop_ul"
kill_workers

[ -s "$tmpdir/ul.err" ] && fail "upload test failed: speed.cloudflare.com returned $(cat "$tmpdir/ul.err")"
r=$(calc_rate "$ul_log")
[ -z "$r" ] && fail "upload test failed: no upload finished in time"
UP_VAL="$r"
UP_PROG='1'

FINISHED=1
STATUS='test complete'
draw 1
