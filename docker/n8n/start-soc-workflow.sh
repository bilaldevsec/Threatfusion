#!/bin/sh
# Array-safe import of ThreatFusion SOAR workflows before starting n8n.
set -eu

import_workflow() {
  src="$1"
  wf_id="$2"
  tmp_wf="/tmp/${wf_id}_import.json"
  if [ -f "$src" ]; then
    node -e '
      const fs = require("fs");
      const raw = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      const arr = Array.isArray(raw) ? raw : [raw];
      fs.writeFileSync(process.argv[2], JSON.stringify(arr));
    ' "$src" "$tmp_wf"
    n8n import:workflow --input="$tmp_wf"
    n8n update:workflow --id="$wf_id" --active=true
    rm -f "$tmp_wf"
  fi
}

import_workflow "/data/workflows/threatfusion_soar_playbook.json" "tf-n8n-soar-playbook-v1"
import_workflow "/data/workflows/threatfusion_live_console_playbook.json" "threatfusion-live-console"
exec n8n start
