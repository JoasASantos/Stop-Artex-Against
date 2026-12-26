#!/usr/bin/env bash
# Leaves the traces an agentic attacker such as ARTEX leaves on a Linux host, harmlessly.
# For testing EDR and SIEM on machines you own. Read-only commands and inert files, all in
# one folder. No exploit, no real secret read, no persistence, no download.
#
#   ./agentic_emulation.sh list
#   ./agentic_emulation.sh run --yes [files discovery webshell sweep metadata]
#   ./agentic_emulation.sh cleanup
set -euo pipefail
root="${AGENTIC_EMULATION_DIR:-/tmp/agentic-emulation}"
note='EMULATION MARKER. Plain text, no code. https://github.com/JoasASantos/Stop-Artex-Against'
all=(files discovery webshell sweep metadata)

list() {
  cat <<'T'
files      T1074.001            files i4028.php, artex-probe-12345 and a tasks/12/i4028 folder
discovery  T1033 T1082 T1016    10+ discovery commands from one shell within seconds
webshell   T1505.003 T1036.003  a process named php-fpm starting id and uname
sweep      T1552.001            fast reads of several kinds of secret file (all fake)
metadata   T1552.005            one request to the cloud metadata address, answer discarded
T
}
pause() { sleep "0.$((RANDOM % 3 + 1))"; }
quiet() { "$@" >/dev/null 2>&1 || true; pause; }

t_files() {
  mkdir -p "$root/www" "$root/tasks/12/i4028"
  printf '%s\n' "$note" | tee "$root/www/i4028.php" "$root/www/i4029.php" "$root/artex-probe-12345" "$root/tasks/12/i4028/notes.txt" >/dev/null
}
t_discovery() {
  quiet id; quiet whoami; quiet uname -a; quiet hostname; quiet cat /etc/os-release; quiet ps aux
  quiet df -h; quiet cat /etc/passwd; quiet netstat -an; quiet env; quiet mount; quiet crontab -l
}
t_webshell() {
  # A shell started under the name php-fpm, with the children web shell rules look for.
  bash -c 'exec -a php-fpm bash -c "id; uname -a; whoami; ls /var/www; hostname"' >/dev/null 2>&1 || true
}
t_sweep() {
  mkdir -p "$root/secrets"
  local f
  for f in .env id_rsa credentials config.php kubeconfig .pgpass .npmrc; do printf 'password=EMULATED-NOT-A-SECRET\n' >"$root/secrets/$f"; done
  for f in "$root"/secrets/* "$root"/secrets/.[a-z]*; do cat "$f" >/dev/null; done
}
t_metadata() {
  # Asks only for the index. On a cloud host this should be refused without a token (IMDSv2).
  local code
  code=$(curl -s -o /dev/null -m 3 -w '%{http_code}' http://169.254.169.254/latest/meta-data/ || true)
  echo "  metadata answered: ${code:-000} (200 means IMDSv1 is still open: fix it)"
}

case "${1:-}" in
  list) list ;;
  run)
    shift
    [ "${1:-}" = --yes ] || { echo 'This writes marker files and runs discovery commands. Add --yes to confirm you may do this here.' >&2; exit 2; }
    shift
    [ $# -gt 0 ] || set -- "${all[@]}"
    for t in "$@"; do
      case " ${all[*]} " in *" $t "*) ;; *) echo "unknown test: $t" >&2; exit 2 ;; esac
    done
    if [ -e "$root" ] && [ ! -f "$root/.agentic-emulation" ]; then echo "$root exists and is not ours: stopping" >&2; exit 1; fi
    mkdir -p "$root" && : >"$root/.agentic-emulation"
    for t in "$@"; do
      echo "$(date -u +%FT%TZ) $t"
      "t_$t"
      sleep 1
    done ;;
  cleanup)
    [ -f "$root/.agentic-emulation" ] || { echo 'nothing to clean'; exit 0; }
    (cd "$root" && rm -f .agentic-emulation artex-probe-12345 www/i4028.php www/i4029.php tasks/12/i4028/notes.txt \
      secrets/{.env,id_rsa,credentials,config.php,kubeconfig,.pgpass,.npmrc})
    find "$root" -depth -type d -empty -delete
    if [ -e "$root" ]; then echo "left in place, not created by this script: $root"; else echo cleaned; fi ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
