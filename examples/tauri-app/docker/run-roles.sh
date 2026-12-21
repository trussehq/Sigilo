#!/usr/bin/env bash
# Inside the container: a virtual screen and the four roles of the self-test, each with its own data folder.
# Done when every role has written DONE (or one has written FAIL or ERROR) to its log.
set -u
shared=/shared
Xvfb :99 -screen 0 1024x768x24 >/dev/null 2>&1 &
export DISPLAY=:99 GDK_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1 WEBKIT_DISABLE_DMABUF_RENDERER=1 \
  WEBKIT_DISABLE_COMPOSITING_MODE=1 WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 NO_AT_BRIDGE=1
sleep 1
export SIGILO_EXAMPLE_DELIVERY="ws://$SERVICES:8081/v0/ws" SIGILO_EXAMPLE_DIRECTORY="http://$SERVICES:8082" \
  SIGILO_EXAMPLE_LOGIN="http://$SERVICES:8083" SIGILO_EXAMPLE_SHARED=$shared SIGILO_EXAMPLE_POLL_MS=${POLL_MS:-2000}
app=/w/examples/tauri-app/target/debug/sigilo-example-app

# role, subject, partner, window, data folder
start() {
  SIGILO_EXAMPLE_SELFTEST=$1 SIGILO_EXAMPLE_NAME=$2 SIGILO_EXAMPLE_PARTNER=$3 SIGILO_EXAMPLE_WINDOW=$4 \
    SIGILO_EXAMPLE_DATA=/data/$1 "$app" >"$shared/$1.out" 2>&1 &
}
start ana "ana-$RUN" "bruno-$RUN" main
start bruno "bruno-$RUN" "ana-$RUN" trusted
start bruno2 "bruno-$RUN" "ana-$RUN" main
start bruno3 "bruno-$RUN" "ana-$RUN" main

end=$((SECONDS + ${TIMEOUT:-900}))
while [ $SECONDS -lt $end ]; do
  done=0
  for role in ana bruno bruno2 bruno3; do
    log=$shared/$role.log
    [ -f "$log" ] || continue
    if grep -qE '^(FAIL|ERROR)' "$log"; then echo "$role failed"; exit 1; fi
    grep -q "^DONE" "$log" && done=$((done + 1))
  done
  [ $done = 4 ] && exit 0
  sleep 2
done
echo "timed out"
exit 1
