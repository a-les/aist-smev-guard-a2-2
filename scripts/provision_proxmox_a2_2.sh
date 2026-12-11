#!/usr/bin/env bash
# scripts/provision_proxmox_a2_2.sh
# Автоматическая раскатка стенда Команды А2.2 (Селезнева О. С. @wauwho + Панфилов А. В. @yo5hh)
# на гипервизоре Proxmox VE 9.2 узла PC-14 лаборатории 1-120 ОмГУ (1 x RTX 5080 16 GB, 32 GB RAM).
#
# Режимы работы (по умолчанию — preflight, безопасная диагностика без изменений):
#   preflight           — полная диагностика готовности узла: шаблон VMID 9001, каналы загрузки
#                         NixOS/Debian, IOMMU/VFIO, драйвер RTX 5080, свободное место, занятые VMID;
#   bootstrap-template  — каналы узла живые: сам определяет актуальный релиз NixOS 25.11
#                         (channels.nixos.org -> releases.nixos.org), скачивает minimal-ISO,
#                         создаёт установочную ВМ VMID 9001 и стартует её (установка NixOS
#                         завершается вручную в noVNC-консоли, затем — finalize-template);
#   import-iso <file>   — офлайн-путь №1 (рекомендован при мёртвом канале): установочная ISO,
#                         заранее скачанная на машине с интернетом, переносится на узел по scp
#                         (scripts/a2_2_laptop_iso_push.sh deploy — с ноутбука в сети лаборатории)
#                         или на USB и копируется в /var/lib/vz/template/iso; далее — как в bootstrap;
#   import-template <f> — офлайн-путь №2: готовый qcow2 из nix build build-vm (flake.nix),
#                         шаблон создаётся полностью автоматически, консоль не нужна;
#   finalize-template   — останавливает установочную ВМ 9001, отключает ISO и превращает её
#                         в золотой шаблон (qm template);
#   iommu-prep          — подготовка гипервизора к пробросу RTX 5080: intel_iommu=on/iommu=pt
#                         в cmdline ядра, чёрный список nouveau, привязка vfio-pci, initramfs.
#                         ПЕРЕЗагрузка узла НЕ выполняется автоматически (ALLOW_REBOOT=1 — явно);
#   provision           — основной поток: мост vmbr221 + NAT + клонирование ВМ 221..225 из шаблона.
#
# Блокеры, выявленные на стенде pve-14 (10.55.10.14) 02.12.2026, и их закрытие:
#   1) нет золотого шаблона VMID 9001 (qm list и /var/lib/vz/template/iso пусты);
#      ВАЖНО: официального qcow2 на канале nixos-25.11 не существует (404) — канал публикует
#      только установочные ISO, поэтому bootstrap работает с ISO, а qcow2-путь — только через
#      офлайн-сборку build-vm из flake.nix (import-template);
#   2) канал channels.nixos.org с узла = 0 bytes/sec (таймаут), Debian ~123 КБ/с; домашние
#     каналы живые (~3.6 МБ/с, ISO 1.54 ГБ качается ~8 мин) -> preflight замеряет канал узла и
#     при пороге < 10 КБ/с отправляет за ISO на другую машину (import-iso);
#   3) в /proc/cmdline нет intel_iommu=on, RTX 5080 занята nouveau, а не vfio-pci -> iommu-prep +
#      однократная перезагрузка гипервизора (внепланово не выполняется никогда).
#
# Статус проверки: синтаксис проверен (bash -n), но НИ ОДИН режим не выполнялся на реальном pve-14 —
# первый прогон начинайте с preflight и читайте вывод до конца.
# Границы скрипта (чтобы не было ложных ожиданий после provision):
#   * provision создаёт и запускает клоны шаблона, но НЕ применяет к ним конфигурации
#     nixosConfigurations.vm-221..225 из flake.nix — для этого нужны репозиторий внутри ВМ и доступ
#     из ВМ к cache.nixos.org (с узла он недоступен, см. блокер 2);
#   * ipconfig0/sshkeys (cloud-init) и «qm agent» на такой NixOS не действуют: в minimal-ISO нет ни
#     cloud-init, ни qemu-guest-agent, и конфигурации flake их не включают. Адреса 10.221.0.21..25
#     заданы в flake.nix (networking.interfaces.eth0), поэтому сетью ВМ обеспечивают только
#     конфигурации flake — либо вручную через консоль;
#   * без IOMMU/VFIO ВМ 221 запускается без RTX 5080 (проброс не подключается).
set -euo pipefail

PVE_NODE="${PVE_NODE:-pc-14}"
TEMPLATE_VMID="${TEMPLATE_VMID:-9001}"
STORAGE_POOL="${STORAGE_POOL:-local-lvm}"
BRIDGE_NAME="${BRIDGE_NAME:-vmbr221}"
SUBNET_CIDR="10.221.0.1/24"
RTX5080_PCI_ADDR="${RTX5080_PCI_ADDR:-0000:01:00}"
GPU_PCI_SHORT="${RTX5080_PCI_ADDR#0000:}"           # 01:00 (матчит обе функции: GPU + аудио)
SSH_PUBKEY_FILE="${SSH_PUBKEY_FILE:-/root/.ssh/authorized_keys}"
ISO_DIR="${ISO_DIR:-/var/lib/vz/template/iso}"
NIXOS_CHANNEL_URL="${NIXOS_CHANNEL_URL:-https://channels.nixos.org/nixos-25.11}"
NIXOS_CACHE_URL="${NIXOS_CACHE_URL:-https://cache.nixos.org/nix-cache-info}"
DEBIAN_MIRROR_URL="${DEBIAN_MIRROR_URL:-https://deb.debian.org/debian/dists/bookworm/Release}"
CHANNEL_SAMPLE_SECONDS="${CHANNEL_SAMPLE_SECONDS:-5}"
CHANNEL_MIN_BYTES_PER_SEC="${CHANNEL_MIN_BYTES_PER_SEC:-10240}"   # 10 КБ/с — нижний порог живого канала
ALLOW_REBOOT="${ALLOW_REBOOT:-0}"
VM_WAIT_SECONDS="${VM_WAIT_SECONDS:-45}"   # ожидание guest agent / SSH на каждом клоне

log_info() {
    printf "\033[1;34m[A2.2-PROVISION]\033[0m %s\n" "$1"
}

log_warn() {
    printf "\033[1;33m[A2.2-WARN]\033[0m %s\n" "$1"
}

log_err() {
    printf "\033[1;31m[A2.2-ERROR]\033[0m %s\n" "$1" >&2
}

check_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        log_err "Скрипт должен запускаться с правами root на гипервизоре Proxmox VE 9.2 (узел ${PVE_NODE}, см. Памятку 1-120: ssh root@10.55.10.14)."
        exit 1
    fi
}

# HTTP-статус ресурса и средняя скорость загрузки (байт/с) за CHANNEL_SAMPLE_SECONDS: "<код> <скорость>".
# Код 000 — ответа нет. Скорость имеет смысл только на крупном объекте: страница канала весит 3 КБ
# и даже на здоровом канале даёт единицы КБ/с.
http_probe() {
    local out
    out="$(curl -LsS -o /dev/null --max-time "${CHANNEL_SAMPLE_SECONDS}" \
        -w '%{http_code} %{speed_download}' "$1" 2>/dev/null)" || true
    if [[ -z "${out}" ]]; then
        out="000 0"
    fi
    printf '%s\n' "${out}"
}

http_status() {
    local out
    out="$(curl -LsS -o /dev/null --max-time "${CHANNEL_SAMPLE_SECONDS}" -w '%{http_code}' "$1" 2>/dev/null)" || true
    printf '%s\n' "${out:-000}"
}

kbps_of() {
    awk -v s="${1:-0}" 'BEGIN {printf "%.0f", s / 1024}'
}

channel_is_usable() {
    local speed="${1:-0}"
    [[ "$(awk -v s="${speed}" -v min="${CHANNEL_MIN_BYTES_PER_SEC}" 'BEGIN {print (s >= min) ? 1 : 0}')" == "1" ]]
}

# Драйвер, который в данный момент держит RTX 5080 (vfio-pci | nouveau | nvidia | none).
gpu_driver_in_use() {
    lspci -k -s "${GPU_PCI_SHORT}" 2>/dev/null \
        | awk '/Kernel driver in use/ {print $NF; found=1} END {if (!found) print "none"}'
}

# IOMMU считается активным только при флаге в cmdline ядра И ненулевых группах IOMMU.
iommu_active() {
    grep -qE '(intel_iommu|amd_iommu)=on' /proc/cmdline 2>/dev/null \
        && [[ -d /sys/kernel/iommu_groups ]] \
        && [[ -n "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ]]
}

# vendor:device идентификаторы всех функций GPU (для options vfio-pci ids=...).
gpu_pci_ids() {
    lspci -n -s "${GPU_PCI_SHORT}" 2>/dev/null \
        | awk '{printf "%s ", $3}' | sed 's/ $//'
}

# channels.nixos.org/<канал> отдаёт 302 на releases.nixos.org/.../nixos-25.11.<N>.<hash>;
# из страницы релиза извлекаем актуальный minimal-ISO для x86_64.
resolve_nixos_iso_url() {
    local release_url iso_href host_base
    release_url="$(curl -LsS -o /dev/null --max-time 30 -w '%{url_effective}' "${NIXOS_CHANNEL_URL}")" || return 1
    if [[ "${release_url}" != *"releases.nixos.org"* ]]; then
        log_err "Не удалось разрешить релиз по каналу ${NIXOS_CHANNEL_URL} (получено: ${release_url})."
        return 1
    fi
    iso_href="$(curl -LsS --max-time 30 "${release_url}" \
        | grep -oE "href='[^']*nixos-minimal-[^']*x86_64-linux\.iso'" \
        | head -1 | sed "s/href='//;s/'\$//")"
    if [[ -z "${iso_href}" ]]; then
        log_err "На странице релиза ${release_url} не найден nixos-minimal-*-x86_64-linux.iso."
        return 1
    fi
    host_base="${release_url%%/nixos/*}"
    printf '%s%s' "${host_base}" "${iso_href}"
}

# Создание пустой установочной ВМ VMID 9001 с подключённой ISO (загрузка с ISO -> установка NixOS в консоли).
create_install_vm_from_iso() {
    local iso_filename="$1"
    local vm_name="nixos-25.11-install-a2-2"

    if qm status "${TEMPLATE_VMID}" >/dev/null 2>&1; then
        log_err "VM ${TEMPLATE_VMID} уже существует. Удалите её (qm destroy ${TEMPLATE_VMID} --destroy-unreferenced-disks 1) перед пересозданием."
        exit 1
    fi

    log_info "Создание установочной ВМ ${TEMPLATE_VMID} (${vm_name}), диск ${STORAGE_POOL}:16G, загрузка с ISO..."
    qm create "${TEMPLATE_VMID}" \
        --name "${vm_name}" \
        --machine q35 \
        --bios ovmf \
        --efidisk0 "${STORAGE_POOL}:1,format=raw,efitype=4m" \
        --cores 2 \
        --sockets 1 \
        --cpu host \
        --memory 2048 \
        --balloon 0 \
        --net0 "virtio,bridge=vmbr0,firewall=1" \
        --scsihw virtio-scsi-single \
        --ostype l26 \
        --scsi0 "${STORAGE_POOL}:16,discard=on,ssd=1" \
        --ide2 "local:iso/${iso_filename},media=cdrom" \
        --ide3 "${STORAGE_POOL}:cloudinit" \
        --boot "order=ide2;scsi0" \
        --vga std

    qm start "${TEMPLATE_VMID}"
    echo
    print_install_instructions
}

# Публичный ключ root гипервизора: с ним шаблон и клоны будут доступны по SSH с узла без пароля.
hypervisor_root_pubkey() {
    local key_file
    for key_file in /root/.ssh/id_ed25519.pub /root/.ssh/id_ecdsa.pub /root/.ssh/id_rsa.pub; do
        if [[ -r "${key_file}" ]]; then
            cat "${key_file}"
            return 0
        fi
    done
    return 1
}

# Минимальная конфигурация NixOS для шаблона: только то, что есть в minimal-ISO.
print_template_config() {
    cat <<EOF
{ ... }:
{
  imports = [ ./hardware-configuration.nix ];
  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;

  networking.hostName = "aist-template";
  # sshd и NetworkManager входят в minimal-ISO (профиль установочного носителя nixpkgs)
  networking.networkmanager.enable = true;
  services.openssh.enable = true;
  services.openssh.settings.PermitRootLogin = "prohibit-password";
  users.users.root.openssh.authorizedKeys.keys = [ "$1" ];
  # qemu-guest-agent и cloud-init в ISO отсутствуют — при офлайн-установке их сюда не добавлять
  system.stateVersion = "25.11";
}
EOF
}

# Инструкция по ручной установке NixOS в консоли установочной ВМ.
print_install_instructions() {
    log_info "=== Установочная ВМ ${TEMPLATE_VMID} запущена с ISO. Установка NixOS — вручную в noVNC-консоли ==="
    log_info "(https://10.55.10.14:8006 -> VM ${TEMPLATE_VMID} -> Console; в live-системе вход root без пароля)"
    log_info "Сеть ВМ во время установки не нужна. Диск /dev/sda, разметка GPT + ESP (у ВМ OVMF и efidisk0):"
    log_info "  1) sgdisk -o -n 1:0:+1G -t 1:ef00 -n 2:0:0 /dev/sda"
    log_info "  2) mkfs.fat -F32 /dev/sda1 && mkfs.ext4 /dev/sda2"
    log_info "  3) mount /dev/sda2 /mnt && mkdir -p /mnt/boot && mount /dev/sda1 /mnt/boot"
    log_info "  4) nixos-generate-config --root /mnt"
    log_info "  5) запишите минимальный configuration.nix — блок команд ниже, целиком"
    log_info "  6) nixos-install"
    log_info "  7) reboot"
    echo
    log_warn "Офлайн ставится только то, что есть в minimal-ISO. По исходникам nixpkgs канала в нём есть sshd"
    log_warn "и NetworkManager, но нет qemu-guest-agent и cloud-init: services.qemuGuest заставит nixos-install"
    log_warn "идти в cache.nixos.org, который с узла недоступен, и установка сорвётся. Поэтому конфигурация"
    log_warn "шаблона — только sshd с ключом root; всё остальное в клоны приносят конфигурации flake.nix."
    local root_key
    if root_key="$(hypervisor_root_pubkey)"; then
        log_info "Публичный ключ root узла уже вписан в конфигурацию:"
    else
        root_key="ssh-ed25519 AAAAZAMENITE_NA_SVOJ_PUBKLUCH a2-2-pve-14"
        log_warn "На узле нет /root/.ssh/id_ed25519.pub, id_ecdsa.pub или id_rsa.pub. Создайте ключ"
        log_warn "(ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519), иначе замените заглушку"
        log_warn "AAAAZAMENITE_... своим публичным ключом: без ключа в шаблон не попасть по SSH."
        log_info "Минимальная конфигурация шаблона:"
    fi
    cat <<EOF
cat > /mnt/etc/nixos/configuration.nix <<'AIST_EOF'
$(print_template_config "${root_key}")
AIST_EOF
EOF
    echo
    log_info "После установки и перезагрузки ВМ:  ./$(basename "$0") finalize-template"
}

# Создание золотого шаблона из готового qcow2 (офлайн-сборка build-vm из flake.nix).
create_template_from_qcow2() {
    local qcow2_path="$1"
    local template_name="$2"

    if qm status "${TEMPLATE_VMID}" >/dev/null 2>&1; then
        log_err "Шаблон VM ${TEMPLATE_VMID} уже существует. Удалите его (qm destroy ${TEMPLATE_VMID} --destroy-unreferenced-disks 1) перед пересозданием."
        exit 1
    fi

    log_info "Создание ВМ ${TEMPLATE_VMID} (${template_name}) на базе qcow2: ${qcow2_path}..."
    qm create "${TEMPLATE_VMID}" \
        --name "${template_name}" \
        --machine q35 \
        --bios ovmf \
        --efidisk0 "${STORAGE_POOL}:1,format=raw,efitype=4m" \
        --cores 2 \
        --sockets 1 \
        --cpu host \
        --memory 2048 \
        --balloon 0 \
        --net0 "virtio,bridge=vmbr0,firewall=1" \
        --scsihw virtio-scsi-single \
        --ostype l26 \
        --agent enabled=1 \
        --ipconfig0 "ip=dhcp" \
        --ide3 "${STORAGE_POOL}:cloudinit" \
        --scsi0 "${STORAGE_POOL}:0,import-from=${qcow2_path},discard=on,ssd=1"

    qm set "${TEMPLATE_VMID}" --boot "order=scsi0"
    qm template "${TEMPLATE_VMID}"
    log_info "Золотой шаблон NixOS 25.11 VM ${TEMPLATE_VMID} создан (UEFI/q35, 2 vCPU / 2 ГБ)."
}

cmd_preflight() {
    local failures=0
    local have_template=0
    local channel_ok=0
    local gpu_ok=0

    log_info "=== Preflight узла ${PVE_NODE}: диагностика 3 блокеров стенда А2.2 ==="

    # --- Блокер 1: золотой шаблон NixOS VMID 9001 ---
    if qm status "${TEMPLATE_VMID}" >/dev/null 2>&1; then
        have_template=1
        log_info "[OK] Шаблон VM ${TEMPLATE_VMID} присутствует."
    else
        log_warn "[FAIL] Шаблон VM ${TEMPLATE_VMID} отсутствует — без него provision не запустится."
        log_warn "       -> каналы узла живые:  ./$(basename "$0") bootstrap-template"
        log_warn "       -> каналы узла мёртвые: scripts/a2_2_laptop_iso_push.sh deploy — на ноутбуке в сети"
        log_warn "          лаборатории (скачает ISO, перебросит на узел, создаст ВМ ${TEMPLATE_VMID}); затем"
        log_warn "          установка NixOS в консоли по подсказке import-iso и finalize-template"
        log_warn "       -> образ собран там, где cache.nixos.org доступен:  ./$(basename "$0") import-template /путь/nixos.qcow2"
        failures=$((failures + 1))
    fi
    local iso_in_dir
    iso_in_dir="$(ls "${ISO_DIR}"/nixos-*-*-x86_64-linux.iso 2>/dev/null | head -1 || true)"
    if [[ -n "${iso_in_dir}" ]]; then
        log_info "[INFO] В ${ISO_DIR} уже лежит установочная ISO: ${iso_in_dir##*/} — годится для import-iso."
    fi

    # --- Блокер 2: каналы NixOS. Скорость меряется на самой ISO: страница канала весит 3 КБ и
    # даёт единицы КБ/с даже на исправном канале. Для cache.nixos.org важна доступность, не скорость. ---
    local iso_url="" nix_code="000" nix_speed="0" nix_kbps cache_code deb_speed deb_kbps
    if iso_url="$(resolve_nixos_iso_url 2>/dev/null)"; then
        read -r nix_code nix_speed <<<"$(http_probe "${iso_url}")"
    fi
    nix_kbps="$(kbps_of "${nix_speed}")"
    cache_code="$(http_status "${NIXOS_CACHE_URL}")"
    if [[ "${nix_code}" == "200" && "${cache_code}" == "200" ]] && channel_is_usable "${nix_speed}"; then
        channel_ok=1
        log_info "[OK] Каналы NixOS живые: ISO ~${nix_kbps} КБ/с, cache.nixos.org отвечает (HTTP 200)."
    else
        log_warn "[FAIL] Каналы NixOS с узла: ISO ${nix_kbps} КБ/с (HTTP ${nix_code}), cache.nixos.org HTTP ${cache_code} (000 = нет ответа)."
        log_warn "       Созданию шаблона это не мешает: ISO качается на ноутбуке и уходит на узел по scp —"
        log_warn "         scripts/a2_2_laptop_iso_push.sh deploy   (на ноутбуке, не на узле)"
        log_warn "       А применить flake.nix (сервисы ВМ 221..225) без cache.nixos.org нельзя: остаётся"
        log_warn "       import-template из qcow2, собранного там, где кэш доступен."
        failures=$((failures + 1))
    fi
    deb_speed="$(http_probe "${DEBIAN_MIRROR_URL}")"
    deb_kbps="$(kbps_of "${deb_speed##* }")"
    log_info "[INFO] Контрольный канал Debian (deb.debian.org): ~${deb_kbps} КБ/с."

    # --- Блокер 3: IOMMU/VFIO и драйвер RTX 5080 ---
    local gpu_ok=1
    if iommu_active; then
        log_info "[OK] IOMMU активен (флаг в /proc/cmdline, группы /sys/kernel/iommu_groups не пусты)."
    else
        gpu_ok=0
        log_warn "[FAIL] IOMMU выключен: в /proc/cmdline нет intel_iommu=on / amd_iommu=on или группы IOMMU пусты."
        log_warn "       -> ./$(basename "$0") iommu-prep, затем ОДНА перезагрузка гипервизора."
        failures=$((failures + 1))
    fi
    local driver
    driver="$(gpu_driver_in_use)"
    case "${driver}" in
        vfio-pci)
            log_info "[OK] RTX 5080 (PCIe ${RTX5080_PCI_ADDR}) занята vfio-pci."
            ;;
        nouveau)
            gpu_ok=0
            log_warn "[FAIL] RTX 5080 занята драйвером nouveau, а не vfio-pci."
            log_warn "       -> ./$(basename "$0") iommu-prep, затем ОДНА перезагрузка гипервизора."
            failures=$((failures + 1))
            ;;
        *)
            gpu_ok=0
            log_warn "[WARN] RTX 5080 не привязана ни к одному драйверу (текущий: ${driver})."
            ;;
    esac

    # --- Общая инфраструктура ---
    if pvesm status 2>/dev/null | awk -v s="${STORAGE_POOL}" '$1 == s {found=1} END {exit !found}'; then
        log_info "[OK] Хранилище ${STORAGE_POOL} доступно (pvesm status)."
    else
        log_warn "[FAIL] Хранилище ${STORAGE_POOL} не найдено (pvesm status)."
        failures=$((failures + 1))
    fi
    if ip link show "${BRIDGE_NAME}" >/dev/null 2>&1; then
        log_info "[INFO] Мост ${BRIDGE_NAME} уже поднят."
    else
        log_info "[INFO] Мост ${BRIDGE_NAME} отсутствует — будет создан на этапе provision."
    fi
    local occupied=""
    local vmid
    for vmid in 221 222 223 224 225; do
        qm status "${vmid}" >/dev/null 2>&1 && occupied+="${vmid} "
    done
    if [[ -n "${occupied}" ]]; then
        log_info "[INFO] Уже существующие ВМ стенда: ${occupied} (клонирование для них пропускается)."
    else
        log_info "[INFO] VMID 221..225 свободны."
    fi

    echo
    # Вердикт различает «provision не запустится» (нет шаблона или хранилища) и «запустится,
    # но с ограничениями» (мёртвый канал, нет IOMMU/VFIO).
    if (( failures == 0 )); then
        log_info "=== Вердикт: все 3 блокера закрыты. Запускайте: ./$(basename "$0") provision ==="
    elif (( have_template == 0 )); then
        log_err "=== Вердикт: открытых пунктов — ${failures}; шаблона нет, provision не запустится."
        log_err "           Закройте блокер 1 (путь без канала узла: a2_2_laptop_iso_push.sh deploy) и повторите preflight. ==="
        exit 1
    else
        log_warn "=== Вердикт: открытых пунктов — ${failures}, но шаблон есть: provision создаст и запустит"
        log_warn "           клоны ВМ 221..225. Ограничения:"
        if (( channel_ok == 0 )); then
            log_warn "           * конфигурации flake.nix к клонам не применить, пока cache.nixos.org с узла недоступен;"
        fi
        if (( gpu_ok == 0 )); then
            log_warn "           * ВМ 221 запустится без RTX 5080, пока нет IOMMU/VFIO (нужны iommu-prep и перезагрузка узла)."
        fi
        log_warn "           Это ещё не стенд из ТЗ — см. «Границы скрипта» в начале файла ($0 без аргументов)."
    fi
}

cmd_bootstrap_template() {
    mkdir -p "${ISO_DIR}"

    log_info "Определяю актуальный релиз NixOS 25.11 (channels.nixos.org -> releases.nixos.org)..."
    local iso_url
    iso_url="$(resolve_nixos_iso_url)"

    log_info "Замер канала узла перед скачиванием ISO (1.54 ГБ): ${iso_url}"
    local code speed
    read -r code speed <<<"$(http_probe "${iso_url}")"
    if [[ "${code}" != "200" ]] || ! channel_is_usable "${speed}"; then
        log_err "Канал узла не тянет ISO (HTTP ${code}, ${speed} Б/с за ${CHANNEL_SAMPLE_SECONDS} с). Скачивание на узле отменено."
        log_err "Путь без канала узла — на ноутбуке в сети лаборатории: scripts/a2_2_laptop_iso_push.sh deploy"
        log_err "(ISO скачивается дома, ~8 мин при 3.6 МБ/с, и уходит на узел по scp; USB не нужен)."
        exit 1
    fi

    local iso_filename
    iso_filename="$(basename "${iso_url}")"
    log_info "Канал живой — скачиваю ISO в ${ISO_DIR}/${iso_filename} (это долго: ~1.54 ГБ)..."
    curl -L --fail --retry 3 --retry-delay 5 -o "${ISO_DIR}/${iso_filename}" "${iso_url}"

    create_install_vm_from_iso "${iso_filename}"
}

cmd_import_iso() {
    local iso_path="${1:-}"
    if [[ -z "${iso_path}" || ! -f "${iso_path}" ]]; then
        log_err "Укажите существующий файл ISO: ./$(basename "$0") import-iso /путь/nixos-minimal-25.11-*-x86_64-linux.iso"
        log_err "ISO скачивается на машине с интернетом (~1.54 ГБ) со страницы канала:"
        log_err "  ${NIXOS_CHANNEL_URL}"
        exit 1
    fi
    case "${iso_path}" in
        *.iso) ;;
        *)  log_err "Ожидается файл .iso, получено: ${iso_path}"; exit 1 ;;
    esac

    mkdir -p "${ISO_DIR}"
    local iso_filename
    iso_filename="$(basename "${iso_path}")"
    if [[ "${iso_path}" != "${ISO_DIR}/${iso_filename}" ]]; then
        log_info "Копирую ISO в ${ISO_DIR}/${iso_filename}..."
        cp "${iso_path}" "${ISO_DIR}/${iso_filename}"
    fi

    create_install_vm_from_iso "${iso_filename}"
}

cmd_finalize_template() {
    if ! qm status "${TEMPLATE_VMID}" >/dev/null 2>&1; then
        log_err "VM ${TEMPLATE_VMID} не найдена — сначала установите NixOS (bootstrap-template / import-iso)."
        exit 1
    fi

    log_info "Остановка установочной ВМ ${TEMPLATE_VMID} и превращение в золотой шаблон..."
    qm stop "${TEMPLATE_VMID}" 2>/dev/null || true
    qm set "${TEMPLATE_VMID}" --delete ide2 --boot "order=scsi0"
    qm template "${TEMPLATE_VMID}"
    log_info "Готово: VM ${TEMPLATE_VMID} — золотой шаблон NixOS 25.11. Клоны унаследуют систему шаблона"
    log_info "как есть (sshd + NetworkManager): адреса 10.221.0.21..25 и сервисы в них попадут только"
    log_info "из конфигураций flake.nix. Далее:"
    log_info "  ./$(basename "$0") preflight   ->  ./$(basename "$0") provision"
}

cmd_import_template() {
    local qcow2_path="${1:-}"
    if [[ -z "${qcow2_path}" || ! -f "${qcow2_path}" ]]; then
        log_err "Укажите существующий файл образа: ./$(basename "$0") import-template /путь/nixos-25.11.qcow2"
        log_err "Сборка образа из flake.nix возможна только там, где доступен cache.nixos.org:"
        log_err "  nix build '.#nixosConfigurations.<имя>.config.system.build.vm'   -> result/nixos.qcow2"
        log_err "Образ конкретной ВМ (vm-221...) в качестве общего шаблона не годится: клоны унаследуют"
        log_err "её имя хоста и адрес. Для шаблона нужна отдельная общая конфигурация."
        exit 1
    fi
    create_template_from_qcow2 "${qcow2_path}" "nixos-25.11-golden-a2-2"
    log_warn "ipconfig0 и guest agent у шаблона заработают, только если в образе есть cloud-init и"
    log_warn "qemu-guest-agent; конфигурации flake.nix их не включают — сеть такого образа задаётся в NixOS."
}

cmd_iommu_prep() {
    log_info "Подготовка гипервизора к пробросу RTX 5080 (PCIe ${RTX5080_PCI_ADDR})..."

    if ! lspci -s "${GPU_PCI_SHORT}" >/dev/null 2>&1; then
        log_err "Устройство PCIe ${GPU_PCI_SHORT} не найдено (lspci). Проверьте RTX5080_PCI_ADDR."
        exit 1
    fi

    # 1. Флаги IOMMU в cmdline ядра (systemd-boot или GRUB).
    local cpu_flag="intel_iommu=on"
    grep -qi 'amd' /proc/cpuinfo && cpu_flag="amd_iommu=on"
    local iommu_params="${cpu_flag} iommu=pt"
    if [[ -f /etc/kernel/cmdline ]]; then
        if ! grep -qE '(intel_iommu|amd_iommu)=on' /etc/kernel/cmdline; then
            printf '%s %s\n' "$(cat /etc/kernel/cmdline)" "${iommu_params}" > /etc/kernel/cmdline
            proxmox-boot-tool refresh >/dev/null 2>&1 || true
            log_info "Cmdline systemd-boot дополнен: ${iommu_params} (/etc/kernel/cmdline)."
        else
            log_info "Флаги IOMMU уже в /etc/kernel/cmdline."
        fi
    elif [[ -f /etc/default/grub ]]; then
        if ! grep -qE '(intel_iommu|amd_iommu)=on' /etc/default/grub; then
            sed -i "s/^GRUB_CMDLINE_LINUX_DEFAULT=\"\(.*\)\"/GRUB_CMDLINE_LINUX_DEFAULT=\"\1 ${iommu_params}\"/" /etc/default/grub
            update-grub >/dev/null 2>&1 || true
            log_info "Cmdline GRUB дополнен: ${iommu_params} (/etc/default/grub)."
        else
            log_info "Флаги IOMMU уже в /etc/default/grub."
        fi
    else
        log_err "Не найден ни /etc/kernel/cmdline, ни /etc/default/grub — добавьте ${iommu_params} в загрузчик вручную."
        exit 1
    fi

    # 2. Запрет nouveau (драйвер, удерживающий RTX 5080 на стенде pve-14).
    cat > /etc/modprobe.d/blacklist-a2-2-nouveau.conf <<'EOF'
# Команда А2.2: nouveau мешает пробросу RTX 5080 в vm-221 (VFIO)
blacklist nouveau
options nouveau modeset=0
EOF
    log_info "Nouveau внесён в чёрный список (/etc/modprobe.d/blacklist-a2-2-nouveau.conf)."

    # 3. Автозагрузка модулей VFIO.
    grep -q '^vfio$' /etc/modules 2>/dev/null || echo "vfio" >> /etc/modules
    grep -q '^vfio_iommu_type1$' /etc/modules 2>/dev/null || echo "vfio_iommu_type1" >> /etc/modules
    grep -q '^vfio_pci$' /etc/modules 2>/dev/null || echo "vfio_pci" >> /etc/modules
    log_info "Модули vfio / vfio_iommu_type1 / vfio_pci добавлены в /etc/modules."

    # 4. Привязка vendor:device идентификаторов RTX 5080 к vfio-pci.
    local pci_ids
    pci_ids="$(gpu_pci_ids)"
    if [[ -n "${pci_ids}" ]]; then
        cat > /etc/modprobe.d/vfio-a2-2-rtx5080.conf <<EOF
# Команда А2.2: проброс RTX 5080 (${RTX5080_PCI_ADDR}) в vm-221-smev-ai-guard-gpu
options vfio-pci ids=${pci_ids// /,}
softdep nouveau pre: vfio-pci
EOF
        log_info "vfio-pci привязан к идентификаторам: ${pci_ids// /,} (/etc/modprobe.d/vfio-a2-2-rtx5080.conf)."
    else
        log_warn "Не удалось прочитать vendor:device (lspci -n) — vfio.conf не создан, проверьте вручную."
    fi

    update-initramfs -u -k all >/dev/null 2>&1
    log_info "Initramfs пересобран (update-initramfs -u -k all)."

    echo
    log_warn "=========================== ВНИМАНИЕ ==========================="
    log_warn "Требуется ОДНОКРАТНАЯ перезагрузка гипервизора pve-14, чтобы:"
    log_warn "  * применился cmdline ядра (${iommu_params});"
    log_warn "  * nouveau выгрузился, а RTX 5080 захватил vfio-pci."
    log_warn "Автоперезагрузка запрещена. После согласования с руководством лаборатории:"
    log_warn "  ALLOW_REBOOT=1 ./$(basename "$0") iommu-prep   (перезагрузит сейчас)"
    log_warn "  или вручную: reboot"
    if [[ "${ALLOW_REBOOT}" == "1" ]]; then
        log_err "ALLOW_REBOOT=1: перезагрузка узла ${PVE_NODE} через 10 секунд (Ctrl+C для отмены)..."
        sleep 10
        reboot
    fi
}

# Ожидание готовности клона: отвечает guest agent (если он есть в госте) или открыт SSH на плановом
# адресе. На NixOS из ISO нет ни того, ни другого — об этом сообщается, а не молчат пять минут.
vm_readiness() {
    local vmid="$1"
    local ip_addr="$2"
    local started=${SECONDS}
    local deadline=$(( SECONDS + VM_WAIT_SECONDS ))
    local agent="нет"
    local ssh_port="закрыт"
    while (( SECONDS < deadline )); do
        if [[ "${agent}" == "нет" ]] && qm agent "${vmid}" ping >/dev/null 2>&1; then
            agent="да"
        fi
        if timeout 3 bash -c "exec 3<>/dev/tcp/${ip_addr}/22" >/dev/null 2>&1; then
            ssh_port="открыт"
            break
        fi
        sleep 3
    done
    log_info "ВМ ${vmid}: guest agent — ${agent}; SSH ${ip_addr}:22 — ${ssh_port} (проверка $(( SECONDS - started )) с)."
    [[ "${ssh_port}" == "открыт" || "${agent}" == "да" ]]
}

cmd_provision() {
    log_info "Проверка наличия золотого шаблона NixOS 25.11 (VMID=${TEMPLATE_VMID})..."
    if ! qm status "${TEMPLATE_VMID}" >/dev/null 2>&1; then
        log_err "Шаблон VM ${TEMPLATE_VMID} не найден. Выполните один из путей создания:"
        log_err "  ./$(basename "$0") bootstrap-template   (канал узла живой)"
        log_err "  ./$(basename "$0") import-iso /путь/nixos-minimal.iso   (ISO с ноутбука или USB + установка в консоли)"
        log_err "  ./$(basename "$0") import-template /путь/nixos.qcow2    (образ из build-vm общей конфигурации)"
        exit 1
    fi

    # Проброс RTX 5080 подключается, только когда он реально заработает: без IOMMU или пока GPU
    # держит nouveau ВМ с hostpci не стартует, поэтому ВМ 221 запускается без GPU.
    local gpu_ready=1
    if ! iommu_active; then
        gpu_ready=0
        log_warn "IOMMU выключен: ВМ 221 будет запущена БЕЗ RTX 5080. Для проброса нужны ./$(basename "$0") iommu-prep"
        log_warn "и перезагрузка узла, затем повторный provision."
    elif [[ "$(gpu_driver_in_use)" != "vfio-pci" ]]; then
        gpu_ready=0
        log_warn "RTX 5080 занята драйвером '$(gpu_driver_in_use)': ВМ 221 будет запущена БЕЗ GPU. Для проброса нужны"
        log_warn "./$(basename "$0") iommu-prep и перезагрузка узла, затем повторный provision."
    fi

    log_info "Настройка изолированного сетевого моста ${BRIDGE_NAME} (${SUBNET_CIDR})..."
    if ! ip link show "${BRIDGE_NAME}" >/dev/null 2>&1; then
        ip link add name "${BRIDGE_NAME}" type bridge
        ip addr add "${SUBNET_CIDR}" dev "${BRIDGE_NAME}"
        ip link set dev "${BRIDGE_NAME}" up
        log_info "Мост ${BRIDGE_NAME} поднят с адресом шлюза ${SUBNET_CIDR}."
    else
        log_info "Мост ${BRIDGE_NAME} уже существует."
    fi

    # Включаем IP forwarding и NAT для выхода лабораторной подсети к пакетному кэшу NixOS
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    iptables -t nat -C POSTROUTING -s 10.221.0.0/24 ! -d 10.221.0.0/24 -j MASQUERADE 2>/dev/null || \
        iptables -t nat -A POSTROUTING -s 10.221.0.0/24 ! -d 10.221.0.0/24 -j MASQUERADE

    clone_and_configure_vm() {
        local vmid="$1"
        local name="$2"
        local cores="$3"
        local memory_mb="$4"
        local disk_gb="$5"
        local ip_addr="$6"
        local attach_gpu="$7"

        if qm status "${vmid}" >/dev/null 2>&1; then
            log_info "ВМ ${vmid} (${name}) уже существует — пропускаем клонирование."
        else
            log_info "Клонирование Linked Clone ВМ ${vmid} (${name}) из шаблона ${TEMPLATE_VMID}..."
            qm clone "${TEMPLATE_VMID}" "${vmid}" \
                --name "${name}" \
                --full 0 \
                --storage "${STORAGE_POOL}"
        fi

        log_info "Ресурсы ВМ ${vmid}: ${cores} vCPU, ${memory_mb} МБ RAM, диск ${disk_gb} ГБ; ipconfig0=${ip_addr}/24"
        log_info "  (ipconfig0 и sshkeys применятся, только если в госте есть cloud-init)."
        qm set "${vmid}" \
            --cores "${cores}" \
            --sockets 1 \
            --cpu host \
            --memory "${memory_mb}" \
            --balloon 0 \
            --net0 "virtio,bridge=${BRIDGE_NAME},firewall=1" \
            --ipconfig0 "ip=${ip_addr}/24,gw=10.221.0.1" \
            --nameserver "10.55.10.254 1.1.1.1 8.8.8.8" \
            --agent enabled=1 \
            --onboot 1 \
            --ostype l26 \
            --scsihw virtio-scsi-single

        qm resize "${vmid}" scsi0 "${disk_gb}G" \
            || log_warn "qm resize ВМ ${vmid} до ${disk_gb} ГБ вернул ошибку — оставлен прежний размер диска."

        if [[ -f "${SSH_PUBKEY_FILE}" ]]; then
            qm set "${vmid}" --sshkeys "${SSH_PUBKEY_FILE}"
        fi

        if [[ "${attach_gpu}" == "true" && "${gpu_ready}" == "1" ]]; then
            log_info "Проброс видеокарты NVIDIA RTX 5080 (PCIe ${RTX5080_PCI_ADDR}) в ВМ ${vmid}..."
            qm set "${vmid}" \
                --machine q35 \
                --bios ovmf \
                --hostpci0 "${RTX5080_PCI_ADDR},pcie=1,rombar=1,x-vga=0"
        fi

        log_info "Запуск ВМ ${vmid} (${name})..."
        if ! qm start "${vmid}"; then
            log_err "ВМ ${vmid} не запустилась — причина в выводе qm start выше."
        fi
    }

    # 1. VM 221: Главный шлюз СМЭВ-Guard + GPU RTX 5080 (12 ГБ RAM, 8 vCPU)
    clone_and_configure_vm 221 "vm-221-smev-ai-guard-gpu" 8 12288 80 "10.221.0.21" "true"

    # 2. VM 222: Защищаемый контур ИИ «АИСТ» + стендовые конфиги ViPNet (4 ГБ RAM, 2 vCPU)
    clone_and_configure_vm 222 "vm-222-aist-mock-gov-llm" 2 4096 30 "10.221.0.22" "false"

    # 3. VM 223: Полигон Red-Teaming (NVIDIA Garak + PyRIT + k6) (4 ГБ RAM, 2 vCPU)
    clone_and_configure_vm 223 "vm-223-garak-pyrit-redteam" 2 4096 30 "10.221.0.23" "false"

    # 4. VM 224: Криптохранилище ПДн и аудит-лога PostgreSQL 16 (4 ГБ RAM, 2 vCPU)
    clone_and_configure_vm 224 "vm-224-pii-vault-postgres" 2 4096 40 "10.221.0.24" "false"

    # 5. VM 225: Мониторинг ИБ ГИС К1 (Prometheus + Grafana + Alertmanager) (4 ГБ RAM, 2 vCPU)
    clone_and_configure_vm 225 "vm-225-prometheus-grafana-soc" 2 4096 30 "10.221.0.25" "false"

    echo
    log_info "Проверка доступности клонов: guest agent или SSH на плановом адресе (до ${VM_WAIT_SECONDS} с на ВМ)..."
    local reachable=0
    local pair vmid ip_addr
    for pair in "221 10.221.0.21" "222 10.221.0.22" "223 10.221.0.23" "224 10.221.0.24" "225 10.221.0.25"; do
        read -r vmid ip_addr <<<"${pair}"
        if vm_readiness "${vmid}" "${ip_addr}"; then
            reachable=$((reachable + 1))
        fi
    done

    echo
    log_info "=== Клоны ВМ 221..225 созданы и запущены на узле ${PVE_NODE}. Это ещё НЕ стенд из ТЗ ==="
    log_warn "Доступны (guest agent или SSH): ${reachable} из 5 ВМ. Конфигурации nixosConfigurations.vm-221..225"
    log_warn "из flake.nix к клонам НЕ применены: у всех пяти ВМ — та же система, что в шаблоне. ipconfig0/sshkeys"
    log_warn "(cloud-init) и qm agent такая NixOS игнорирует, DHCP на мосту ${BRIDGE_NAME} нет — плановые"
    log_warn "адреса внутрь ВМ не попали."
    log_warn "Временный адрес до перезагрузки задаётся в консоли ВМ (веб-интерфейс Proxmox -> VM -> Console):"
    log_warn "  ip link                                  # узнать имя интерфейса вместо <iface>"
    log_warn "  ip addr add <адрес>/24 dev <iface> && ip link set <iface> up && ip route add default via 10.221.0.1"
    log_warn "Плановые адреса (по flake.nix): 221 -> 10.221.0.21, 222 -> 10.221.0.22, 223 -> 10.221.0.23,"
    log_warn "224 -> 10.221.0.24, 225 -> 10.221.0.25; шлюз 10.221.0.1."
    log_warn "Сервисы ВМ 221..225 заработают только после применения их конфигураций flake.nix: для этого"
    log_warn "внутри ВМ нужны репозиторий и доступ к cache.nixos.org. Мост и NAT не внесены в"
    log_warn "/etc/network/interfaces — после перезагрузки узла повторите provision."
}

usage() {
    awk 'NR > 1 { if ($0 !~ /^#/) exit; sub(/^# ?/, ""); print }' "$0"
}

main() {
    local mode="${1:-preflight}"
    case "${mode}" in
        preflight)          check_root; cmd_preflight ;;
        bootstrap-template) check_root; cmd_bootstrap_template ;;
        import-iso)         check_root; cmd_import_iso "${2:-}" ;;
        import-template)    check_root; cmd_import_template "${2:-}" ;;
        finalize-template)  check_root; cmd_finalize_template ;;
        iommu-prep)         check_root; cmd_iommu_prep ;;
        provision)          check_root; cmd_provision ;;
        *)                  usage; exit 1 ;;
    esac
}

main "$@"
