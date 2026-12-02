#!/usr/bin/env bash
# Merge auth.log, erp.jsonl and nginx-access.log into one time-sorted view.
# usage: ./timeline.sh [dir]   (default: this folder)   e.g. ./timeline.sh | grep -E "svc_backup2|admin.ops"
cd "${1:-$(dirname "$0")}" || exit 1
{
  awk '{t=$1; $1=""; print substr(t,1,19) "  AUTH " $0}' auth.log
  jq -r '"\(.ts[0:19])  APP   \(.level) \(.event) \(.user // .approver // "") \(.amount // "") \(.file // "")"' erp.jsonl
  awk '{split($4,a,/[\[\/:]/); m=index("JanFebMarAprMayJunJulAugSepOctNovDec",a[3]);
        printf "%s-%02d-%sT%s:%s:%s  WEB   %s %s %s %s\n", a[4], (m+2)/3, a[2], a[5], a[6], a[7], $1, $6, $7, $9}' nginx-access.log | tr -d '"'
} | sort
