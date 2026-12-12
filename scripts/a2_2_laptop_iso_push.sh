#!/usr/bin/env bash
# scripts/a2_2_laptop_iso_push.sh
# Ноутбучный помощник Команды А2.2 (Панфилов А. В. @yo5hh) для развёртывания стенда P-01.
# Запускается НЕ на pve-14, а на ноутбуке студента (Git Bash под Windows / любой Linux),
# подключённом к Wi-Fi 120A-Lab лаборатории 1-120 ОмГУ (прямой доступ к серверам 10.55.10.x).
#
# Зачем: канал pve-14 до channels.nixos.org мёртв (0 bytes/sec), а официальный qcow2
# nixos-25.11 вообще не существует (404) — канал публикует только установочные ISO.
# Поэтому ISO скачивается на ноутбук (дома ~8 мин при 3.6 МБ/с) и перебрасывается
# напрямую на pve-14 по scp через лабораторный Wi-Fi — USB-носитель не нужен.
#
# Режимы:
#   download [dir]  — скачать minimal-ISO NixOS 25.11 в dir (по умолчанию ./a2_2_iso)
#                     и сверить SHA-256 с эталоном releases.nixos.org (докачка при обрыве);
#   push <iso>      — перебросить ISO на pve-14 (scp) и сверить SHA-256 уже на узле;
#   deploy [dir]    — всё сразу: download (если ISO нет) + push + копия provision-скрипта
#                     на узел + удалённый «import-iso» (создание установочной ВМ 9001);
#   finalize        — удалённо выполнить finalize-template (ВМ 9001 -> золотой шаблон);
#                     вызывается ПОСЛЕ ручной установки NixOS в noVNC-консоли;
#   iommu           — удалённо выполнить iommu-prep (подготовка VFIO; перезагрузку не делает);
#   status          — удалённо выполнить preflight (диагностика 3 блокеров стенда);
#   provision       — удалённо выполнить provision (мост + клоны ВМ 221..225; см. примечание ниже).
#
# Пример полного визита в лабораторию:
#   ./scripts/a2_2_laptop_iso_push.sh deploy        # скачает + перебросит + создаст ВМ 9001
#   ... установка NixOS в noVNC-консоли ВМ 9001 (7 команд печатает import-iso) ...
#   ./scripts/a2_2_laptop_iso_push.sh finalize      # ВМ 9001 -> золотой шаблон
#   ./scripts/a2_2_laptop_iso_push.sh iommu         # VFIO-подготовка, затем reboot по согласованию
#   ./scripts/a2_2_laptop_iso_push.sh status        # preflight покажет, что ещё открыто
#   ./scripts/a2_2_laptop_iso_push.sh provision     # VM 221..225: только клоны шаблона
#
# Честно о результате: provision создаёт и запускает клоны, но НЕ применяет к ним конфигурации
# nixosConfigurations.vm-221..225 из flake.nix и НЕ настраивает сеть внутри ВМ (NixOS,
# установленная из ISO, без cloud-init игнорирует ipconfig0/sshkeys). Для этого нужны репозиторий
# внутри ВМ и доступ из ВМ к cache.nixos.org — скрипт этого не делает.
#
# Статус проверки: синтаксис проверен (bash -n), но НИ ОДИН режим не выполнялся на реальном pve-14.
# Первый прогон начинайте с status (preflight) и читайте вывод до конца.
set -euo pipefail

PVE_HOST="${PVE_HOST:-root@10.55.10.14}"
ISO_DIR_PVE="${ISO_DIR_PVE:-/var/lib/vz/template/iso}"
ISO_DIR_LOCAL="${ISO_DIR_LOCAL:-a2_2_iso}"
PROVISION_REMOTE_PATH="${PROVISION_REMOTE_PATH:-/root/provision_proxmox_a2_2.sh}"
NIXOS_CHANNEL_URL="${NIXOS_CHANNEL_URL:-https://channels.nixos.org/nixos-25.11}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROVISION_LOCAL="${SCRIPT_DIR}/provision_proxmox_a2_2.sh"
SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)

log_info() {
    printf "\033[1;34m[A2.2-LAPTOP]\033[0m %s\n" "$1" >&2
}

log_err() {
    printf "\033[1;31m[A2.2-ERROR]\033[0m %s\n" "$1" >&2
}

log_warn() {
    printf "\033[1;33m[A2.2-WARN]\033[0m %s\n" "$1" >&2
}

sha256_of() {
    sha256sum "$1" | awk '{print $1}'
}

# channels.nixos.org/<канал> -> 302 -> releases.nixos.org -> href minimal-ISO x86_64.
resolve_nixos_iso_url() {
    local release_url iso_href host_base
    release_url="$(curl -LsS -o /dev/null --max-time 30 -w '%{url_effective}' "${NIXOS_CHANNEL_URL}")"
    if [[ "${release_url}" != *"releases.nixos.org"* ]]; then
        log_err "Не удалось разрешить релиз по каналу ${NIXOS_CHANNEL_URL} (получено: ${release_url})."
        exit 1
    fi
    iso_href="$(curl -LsS --max-time 30 "${release_url}" \
        | grep -oE "href='[^']*nixos-minimal-[^']*x86_64-linux\.iso'" \
        | head -1 | sed "s/href='//;s/'\$//")"
    if [[ -z "${iso_href}" ]]; then
        log_err "На странице ${release_url} не найден nixos-minimal-*-x86_64-linux.iso."
        exit 1
    fi
    host_base="${release_url%%/nixos/*}"
    printf '%s%s\n%s\n' "${host_base}" "${iso_href}" "${host_base}${iso_href}.sha256"
}

check_iso_checksum() {
    local iso_file="$1"
    local expected="$2"
    local actual
    actual="$(sha256_of "${iso_file}")"
    if [[ "${actual}" != "${expected}" ]]; then
        log_err "SHA-256 не совпал: ожидалось ${expected}, получено ${actual}."
        log_err "Файл ${iso_file} повреждён — удалите его и повторите download."
        exit 1
    fi
    log_info "SHA-256 OK: ${actual:0:16}..."
}

cmd_download() {
    local dir="${1:-${ISO_DIR_LOCAL}}"
    mkdir -p "${dir}"

    log_info "Определяю актуальный релиз NixOS 25.11..."
    mapfile -t urls < <(resolve_nixos_iso_url)
    if [[ ${#urls[@]} -lt 2 || -z "${urls[0]:-}" ]]; then
        exit 1
    fi
    local iso_url="${urls[0]}"
    local sha_url="${urls[1]}"
    local iso_name
    iso_name="$(basename "${iso_url}")"
    local expected
    expected="$(curl -LsS --fail --max-time 30 "${sha_url}" | awk '{print $1}')"
    log_info "ISO:  ${iso_url}"
    log_info "SHA256: ${expected}"

    local target="${dir}/${iso_name}"
    if [[ -f "${target}" ]] && [[ "$(sha256_of "${target}")" == "${expected}" ]]; then
        log_info "ISO уже скачана и целостна: ${target}"
    else
        log_info "Скачивание (~1.54 ГБ, при обрыве запустите снова — докачается с -C -)..."
        curl -L --fail --retry 5 --retry-delay 5 -C - -o "${target}" "${iso_url}"
        check_iso_checksum "${target}" "${expected}"
    fi
    printf '%s\n' "${target}"
}

check_laptop_prereqs() {
    command -v ssh >/dev/null || { log_err "ssh не найден (в Windows используйте Git Bash)."; exit 1; }
    command -v scp >/dev/null || { log_err "scp не найден (в Windows используйте Git Bash)."; exit 1; }
    command -v sha256sum >/dev/null || { log_err "sha256sum не найден (в Windows используйте Git Bash)."; exit 1; }
}

# Передача текстового файла на узел без CR. Рабочее дерево на Windows может оказаться в CRLF
# (core.autocrlf=true), а bash на Debian падает на первой же строке «set -euo pipefail\r».
# На узле сверяется SHA-256 с локальной копией без CR и проверяется синтаксис (bash -n).
push_text_file() {
    local local_path="$1"
    local remote_path="$2"
    local cr_count expected actual
    cr_count="$(tr -cd '\r' < "${local_path}" | wc -c)"
    if [[ "$((cr_count))" -ne 0 ]]; then
        log_warn "В ${local_path} $((cr_count)) CR (рабочее дерево в CRLF) — на узел уходит копия без них."
    fi
    expected="$(tr -d '\r' < "${local_path}" | sha256sum | awk '{print $1}')"
    tr -d '\r' < "${local_path}" | ssh "${SSH_OPTS[@]}" "${PVE_HOST}" "cat > '${remote_path}'"
    actual="$(ssh "${SSH_OPTS[@]}" "${PVE_HOST}" "sha256sum '${remote_path}'" | awk '{print $1}')"
    if [[ "${actual}" != "${expected}" ]]; then
        log_err "Файл на узле (${remote_path}) отличается от локальной копии без CR — выполнять нельзя."
        log_err "Повторите передачу: $0 deploy (или запуск удалённого режима обновит копию)."
        exit 1
    fi
    ssh "${SSH_OPTS[@]}" "${PVE_HOST}" "bash -n '${remote_path}'"
    log_info "${remote_path}: передан без CR, SHA-256 сверен, синтаксис в порядке (bash -n)."
}

cmd_push() {
    check_laptop_prereqs
    local iso_path="${1:-}"
    if [[ -z "${iso_path}" || ! -f "${iso_path}" ]]; then
        log_err "Укажите скачанную ISO: $0 push ${ISO_DIR_LOCAL}/nixos-minimal-25.11-*-x86_64-linux.iso"
        exit 1
    fi
    local iso_name
    iso_name="$(basename "${iso_path}")"

    log_info "Проверка доступности ${PVE_HOST}..."
    ssh "${SSH_OPTS[@]}" "${PVE_HOST}" "hostname; pveversion" || {
        log_err "pve-14 недоступен. Подключитесь к Wi-Fi 120A-Lab (пароль и адреса — в Памятке 1-120)."
        exit 1
    }

    log_info "Переброска ${iso_name} на ${PVE_HOST}:${ISO_DIR_PVE}/ (~1.54 ГБ по лабораторному Wi-Fi)..."
    ssh "${SSH_OPTS[@]}" "${PVE_HOST}" "mkdir -p ${ISO_DIR_PVE}"
    scp "${SSH_OPTS[@]}" "${iso_path}" "${PVE_HOST}:${ISO_DIR_PVE}/${iso_name}"

    log_info "Сверка SHA-256 на узле..."
    local local_sha remote_sha
    local_sha="$(sha256_of "${iso_path}")"
    remote_sha="$(ssh "${SSH_OPTS[@]}" "${PVE_HOST}" "sha256sum ${ISO_DIR_PVE}/${iso_name}" | awk '{print $1}')"
    if [[ "${local_sha}" != "${remote_sha}" ]]; then
        log_err "SHA-256 на узле не совпал (локально ${local_sha}, на узле ${remote_sha}) — повторите push."
        exit 1
    fi
    log_info "ISO целостна на узле: ${ISO_DIR_PVE}/${iso_name}"
}

cmd_deploy() {
    local dir="${1:-${ISO_DIR_LOCAL}}"
    local iso_path
    iso_path="$(cmd_download "${dir}" | tail -1)"

    cmd_push "${iso_path}"

    log_info "Копия provision-скрипта на узел (${PROVISION_REMOTE_PATH})..."
    push_text_file "${PROVISION_LOCAL}" "${PROVISION_REMOTE_PATH}"

    local iso_name
    iso_name="$(basename "${iso_path}")"
    log_info "Удалённое создание установочной ВМ 9001 (import-iso)..."
    ssh "${SSH_OPTS[@]}" "${PVE_HOST}" "bash ${PROVISION_REMOTE_PATH} import-iso ${ISO_DIR_PVE}/${iso_name}"
    log_info "Дальше — установка NixOS в noVNC-консоли ВМ 9001 (инструкцию напечатал import-iso), затем: $0 finalize"
}

cmd_remote_mode() {
    check_laptop_prereqs
    local mode="$1"
    # Копия на узле обновляется при каждом запуске: локальные правки не должны оставаться на ноутбуке.
    push_text_file "${PROVISION_LOCAL}" "${PROVISION_REMOTE_PATH}"
    log_info "Удалённый запуск на ${PVE_HOST}: $(basename "${PROVISION_REMOTE_PATH}") ${mode}"
    ssh "${SSH_OPTS[@]}" "${PVE_HOST}" "bash ${PROVISION_REMOTE_PATH} ${mode}"
}

usage() {
    awk 'NR > 1 { if ($0 !~ /^#/) exit; sub(/^# ?/, ""); print }' "$0"
}

main() {
    local mode="${1:-usage}"
    case "${mode}" in
        download) cmd_download "${2:-}" ;;
        push)     cmd_push "${2:-}" ;;
        deploy)   cmd_deploy "${2:-}" ;;
        finalize) cmd_remote_mode finalize-template ;;
        iommu)    cmd_remote_mode iommu-prep ;;
        status)   cmd_remote_mode preflight ;;
        provision) cmd_remote_mode provision ;;
        *)        usage ;;
    esac
}

main "$@"
