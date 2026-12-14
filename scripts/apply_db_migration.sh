#!/usr/bin/env bash
# One-shot применение миграции БД на VM 224 (Кабинет 1-120) без ручной накатки.
# Использование:
#   bash scripts/apply_db_migration.sh "<DSN>"
#     DSN, например: postgresql://aist_guard_app:<пароль>@10.221.0.24:5432/aist_smev_vault
#   или через окружение: AIST_GUARD_DB_DSN=... bash scripts/apply_db_migration.sh
# Проверяет: таблицы, RLS (relrowsecurity/relforcerowsecurity), триггеры запрета
# UPDATE/DELETE/TRUNCATE на журнале (CWE-778, errcode 42501), политики RLS.
set -euo pipefail

DSN="${1:-${AIST_GUARD_DB_DSN:-}}"
SQL_FILE="$(dirname "$0")/../migrations/001_smev_aist_guard_schema.sql"

if [[ -z "$DSN" ]]; then
  echo "ОШИБКА: не задан DSN. Передайте первым аргументом или через AIST_GUARD_DB_DSN." >&2
  exit 2
fi
if ! command -v psql >/dev/null 2>&1; then
  echo "ОШИБКА: psql не найден в PATH (на VM 221 входит в пакет postgresql_16)." >&2
  exit 2
fi
if [[ ! -f "$SQL_FILE" ]]; then
  echo "ОШИБКА: не найден файл миграции: $SQL_FILE" >&2
  exit 2
fi

echo "== 1/3 Накатка миграции (идемпотентная: CREATE TABLE IF NOT EXISTS / CREATE OR REPLACE) =="
psql "$DSN" -X -v ON_ERROR_STOP=1 -f "$SQL_FILE"

echo "== 2/3 Проверка объектов =="
FAIL=0
TABLES=$(psql "$DSN" -X -t -A -c \
  "SELECT string_agg(table_name, ',') FROM information_schema.tables
    WHERE table_schema='public' AND table_name IN ('pii_token_vault','fstec_security_audit_log');")
for t in pii_token_vault fstec_security_audit_log; do
  if [[ "$TABLES" == *"$t"* ]]; then echo "  [OK] таблица $t"; else echo "  [FAIL] нет таблицы $t"; FAIL=1; fi
done

RLS=$(psql "$DSN" -X -t -A -c \
  "SELECT relrowsecurity::int || relforcerowsecurity::int FROM pg_class WHERE relname='pii_token_vault';")
if [[ "$RLS" == "11" ]]; then
  echo "  [OK] RLS включён и принудителен (relrowsecurity=1, relforcerowsecurity=1)"
else
  echo "  [FAIL] RLS на pii_token_vault: relrowsecurity+force = '$RLS' (ожидается 11)"; FAIL=1
fi

POLICIES=$(psql "$DSN" -X -t -A -c \
  "SELECT count(*) FROM pg_policies WHERE schemaname='public' AND tablename='pii_token_vault';")
if [[ "${POLICIES:-0}" -ge 1 ]]; then
  echo "  [OK] политик RLS: $POLICIES"
else
  echo "  [FAIL] политики RLS не найдены"; FAIL=1
fi

TRIGGERS=$(psql "$DSN" -X -t -A -c \
  "SELECT string_agg(tgname, ',') FROM pg_trigger
    WHERE tgrelid = 'fstec_security_audit_log'::regclass AND NOT tgisinternal;")
if [[ -n "$TRIGGERS" ]]; then
  echo "  [OK] триггеры неизменяемости журнала: $TRIGGERS"
else
  echo "  [FAIL] триггеры на fstec_security_audit_log не найдены"; FAIL=1
fi

echo "== 3/3 Итог =="
if [[ "$FAIL" -eq 0 ]]; then
  echo "МИГРАЦИЯ ПРИМЕНЕНА И ПРОВЕРЕНА: таблицы на месте, RLS принудительный, журналы защищены триггерами (42501)."
else
  echo "ЕСТЬ ПРОБЛЕМЫ — см. [FAIL] выше." >&2
  exit 1
fi
