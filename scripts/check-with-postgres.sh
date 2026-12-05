#!/usr/bin/env bash
set -euo pipefail
# A disposable, socket-only cluster; never connects to an application database.
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

is_pg_bin() {
  [[ -n "$1" && -x "$1/initdb" && -x "$1/pg_ctl" && -x "$1/postgres" ]]
}

pg_bin="${STUHELPER_TEST_PG_BIN:-}"
if [[ -z "$pg_bin" ]] && command -v pg_config >/dev/null 2>&1; then
  candidate="$(pg_config --bindir 2>/dev/null || true)"
  if is_pg_bin "$candidate"; then
    pg_bin="$candidate"
  fi
fi
if [[ -z "$pg_bin" ]] && initdb_path="$(command -v initdb)"; then
  candidate="$(dirname -- "$initdb_path")"
  if is_pg_bin "$candidate"; then
    pg_bin="$candidate"
  fi
fi
if [[ -z "$pg_bin" ]] && command -v dpkg-query >/dev/null 2>&1; then
  pg_package="$(dpkg-query -W -f='${Depends}' postgresql 2>/dev/null | grep -oE 'postgresql-[0-9]+' | head -n 1 || true)"
  if [[ -n "$pg_package" ]]; then
    pg_bin="/usr/lib/postgresql/${pg_package#postgresql-}/bin"
  fi
fi
if ! is_pg_bin "$pg_bin"; then
  echo 'PostgreSQL server binaries not found. Set STUHELPER_TEST_PG_BIN to the directory containing initdb, pg_ctl and postgres.' >&2
  exit 1
fi
export STUHELPER_TEST_PG_BIN="$pg_bin"
"$pg_bin/postgres" --version
task_dir="$(mktemp -d /tmp/stuhelper-storage-check.XXXXXX)"
cleanup() {
  if "$pg_bin/pg_ctl" -D "$task_dir/data" status >/dev/null 2>&1; then
    "$pg_bin/pg_ctl" -D "$task_dir/data" -m immediate -w stop || return 1
  fi
  rm -rf -- "$task_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$task_dir/socket"
"$pg_bin/initdb" -D "$task_dir/data" --auth-local=trust --auth-host=reject --no-locale --encoding=UTF8 >/dev/null
"$pg_bin/pg_ctl" -D "$task_dir/data" -l "$task_dir/server.log" -o "-h '' -k $task_dir/socket -p 55439" -w start >/dev/null
dsn="host=$task_dir/socket port=55439 user=$(id -un) dbname=postgres sslmode=disable"
export STUHELPER_STORAGE_TEST_DSN="$dsn"
export STUHELPER_MEDIA_TEST_DSN="$dsn"
export STUHELPER_CONTRIBUTION_TEST_DSN="$dsn"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    printf 'Storage suite source: `%s`\n\n' "$(git rev-parse HEAD)"
    printf 'BHpan adapter source: `bhpan/`\n\n'
    printf 'Database: `%s`; GOWORK=off; isolated socket-only test cluster.\n' "$("$pg_bin/postgres" --version)"
  } >> "$GITHUB_STEP_SUMMARY"
fi
make check
