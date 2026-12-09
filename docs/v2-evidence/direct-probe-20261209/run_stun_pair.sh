#!/usr/bin/env bash
set -u
W='S:/apps/llm/agentwork/dialhome/.tmp'
PY='C:/Users/takomi/.dsh/dsh-runtimes/dsh-primary-runtime/dependencies/python/python.exe'
rm -f "$W/local_ep.txt" "$W/local_peer.txt" "$W/local_probe.log" "$W/school_probe.log" "$W/school_peer.txt"
"$PY" -I "$W/stun_probe.py" --server stun.l.google.com:19302 --out "$W/local_ep.txt" --peer-file "$W/local_peer.txt" --label local --timeout 60 > "$W/local_probe.log" 2>&1 &
LPID=$!
for i in $(seq 1 30); do [ -s "$W/local_ep.txt" ] && break; sleep 0.2; done
LOCAL_EP=$(tr -d '\r\n' < "$W/local_ep.txt")
echo "local_ep=$LOCAL_EP"
printf '%s\n' "$LOCAL_EP" > "$W/school_peer.txt"
scp -q "$W/school_peer.txt" school-guest:C:/Users/YiZhidi/AppData/Local/Temp/school_peer.txt
ssh -o ConnectTimeout=8 school-guest 'D:\yzd\app\Python315\python.exe C:\Users\YiZhidi\AppData\Local\Temp\stun_probe.py --server stun.l.google.com:19302 --out C:\Users\YiZhidi\AppData\Local\Temp\school_ep.txt --peer-file C:\Users\YiZhidi\AppData\Local\Temp\school_peer.txt --label school --timeout 60' > "$W/school_probe.log" 2>&1 &
SPID=$!
for i in $(seq 1 100); do grep -q 'MAPPED.*school' "$W/school_probe.log" 2>/dev/null && break; sleep 0.2; done
SCHOOL_EP=$(sed -n 's/.*MAPPED.*endpoint=//p' "$W/school_probe.log" | head -1 | tr -d '\r')
echo "school_ep=$SCHOOL_EP"
if [ -n "$SCHOOL_EP" ]; then printf '%s\n' "$SCHOOL_EP" > "$W/local_peer.txt"; fi
wait $LPID; LRC=$?
wait $SPID; SRC=$?
echo "local_rc=$LRC school_rc=$SRC"
echo "=== local ==="; cat "$W/local_probe.log"
echo "=== school ==="; cat "$W/school_probe.log"
