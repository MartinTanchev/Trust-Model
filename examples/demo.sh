#!/usr/bin/env bash
# End-to-end demo of Trust-Model with the `tm` CLI.
# Usage: examples/demo.sh [path-to-tm]   (default: target/release/tm)
set -euo pipefail

TM="$(realpath "${1:-target/release/tm}")"
WORK="$(mktemp -d)"
cd "$WORK"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "Keys: authority, auditor, transparency log, owner, shop, bot"
for k in authority auditor log owner shop bot; do printf '%-10s ' "$k"; $TM keygen $k 2>/dev/null; done

step "Policies: who each party trusts, and what each level may do"
cat > bot.policy <<EOF
authority authority.pub
auditor   auditor.pub
log       log.pub
min-level 1
EOF
cat > issuer.policy <<EOF
authority authority.pub
log       log.pub
min-level 0          # bots arrive with a self-signed (L0) identity
EOF

step "Authority verifies the owner (Level 2)"
$TM owner-grant --authority authority.key --owner owner.pub --name acme-robotics --level 2 \
    --caps 'orders.*,payments.*,inventory.*' --spend 100000 --depth 2 --days 365 --out owner.cred >/dev/null
$TM log append --dir log --log-key log.key --cred owner.cred

step "Owner certifies its shop service"
$TM grant --key owner.key --cred owner.cred --policy bot.policy --to shop.pub --name shop \
    --caps 'inventory.*' --spend 0 --hours 24 --out shop.cred >/dev/null
$TM log append --dir log --log-key log.key --cred shop.cred

step "Owner enrolls the bot, then runs its issuer"
MODEL=$(printf 'pretend these are model weights' > weights.bin; $TM hash weights.bin)
$TM enroll --dir enroll --agent bot.pub --name buyer-bot --caps 'orders.create,orders.read,payments.spend' \
    --spend 5000 --depth 1 --ttl 3600 --model "$MODEL"
$TM issuer --listen 127.0.0.1:7401 --key owner.key --cred owner.cred --enroll enroll --policy issuer.policy \
    --log log --log-key log.key 2>issuer.log &
sleep 0.5

step "The bot requests its own credential (it connects with a self-signed L0 identity)"
$TM request --issuer 127.0.0.1:7401 --key bot.key --name buyer-bot --policy bot.policy \
    --model-file weights.bin --out bot.cred
cat issuer.log

step "An unenrolled key is refused"
$TM keygen stranger >/dev/null 2>&1
$TM request --issuer 127.0.0.1:7401 --key stranger.key --name sneaky --policy bot.policy \
    --out stranger.cred 2>&1 | sed 's/^/  /' || true

step "The shop's policy: orders need L2, payments need L3, everything must be logged"
$TM log revocations --dir log --log-key log.key --out revoked.tmr
cat > shop.policy <<EOF
authority      authority.pub
auditor        auditor.pub
log            log.pub
revocations    revoked.tmr max-age 600
min-level      1
require-logged 2
allow orders.read   1
allow orders.*      2
allow payments.*    3
EOF
$TM serve --listen 127.0.0.1:7402 --key shop.key --cred shop.cred --policy shop.policy 2>shop.log &
sleep 0.5

call() { $TM call --connect 127.0.0.1:7402 --key "$1.key" --cred "$1.cred" --policy bot.policy "${@:2}" 2>&1 | grep -v '^connected' | sed 's/^/  /' || true; }

step "Bot (L2): orders yes, payments no"
call bot --action orders.create
call bot --action payments.spend --amount 100

step "An auditor attests the bot's model: Level 3"
$TM attest --auditor auditor.key --model-file weights.bin --statement "passed agent-safety eval v3" --out bot.att
$TM attach --cred bot.cred --att bot.att
call bot --action payments.spend --amount 4999
call bot --action payments.spend --amount 5001
call bot --action inventory.read

step "The bot spins up a read-only sub-agent (must be logged to be accepted)"
$TM keygen reader >/dev/null 2>&1
$TM grant --key bot.key --cred bot.cred --policy bot.policy --to reader.pub --name buyer-bot/reader \
    --caps orders.read --spend 0 --hours 1 --out reader.cred >/dev/null
call reader --action orders.read
$TM log append --dir log --log-key log.key --cred reader.cred
call reader --action orders.read
call reader --action orders.create

step "Inspect the sub-agent's chain"
$TM inspect --cred reader.cred --policy shop.policy

step "Revoke the bot. The shop reloads its policy; bot and sub-agent are both refused"
BOT_GRANT=$($TM inspect --cred bot.cred --policy bot.policy | awk '/^  \[1\]/{f=1} f && $1 == "id" && !done {print $2; done=1}')
$TM log revoke --dir log --grant "$BOT_GRANT" --reason "decommissioned"
$TM log revocations --dir log --log-key log.key --out revoked.tmr
kill %2; sleep 0.2
$TM serve --listen 127.0.0.1:7402 --key shop.key --cred shop.cred --policy shop.policy 2>>shop.log &
sleep 0.5
$TM call --connect 127.0.0.1:7402 --key bot.key --cred bot.cred --policy bot.policy --action orders.read 2>&1 | sed 's/^/  /' || true
$TM call --connect 127.0.0.1:7402 --key reader.key --cred reader.cred --policy bot.policy --action orders.read 2>&1 | sed 's/^/  /' || true

step "Transparency log"
$TM log show --dir log

step "Shop's view"
cat shop.log
