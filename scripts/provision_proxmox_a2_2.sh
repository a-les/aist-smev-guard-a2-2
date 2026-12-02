#!/usr/bin/env bash
# scripts/provision_proxmox_a2_2.sh
# Автоматическая раскатка стенда Команды А2.2 (Селезнева О. С. @wauwho + Панфилов А. В. @yo5hh)
# на гипервизоре Proxmox VE 9.2 узла PC-14 лаборатории 1-120 ОмГУ (1 x RTX 5080 16 GB, 32 GB RAM).
#
# Режимы работы (по умолчанию — preflight, безопасная диагностика без изменений):
#   preflight           — полная диагностика готовности узла: шаблон VMID 9001, каналы загрузки
#                         NixOS/Debian, IOMMU/VFIO, драйвер RTX 5080, свободное место, занятые VMID;
#   bootstrap-template  — скачивание официального qcow2 NixOS 25.11 и создание золотого шаблона
#                         VMID 9001 (требует живого канала до channels.nixos.org);
#   import-template     — создание золотого шаблона VMID 9001 из заранее собранного qcow2
#                         (офлайн-путь для узла с мёртвым каналом: образ собирается на машине
#                         с доступом к cache.nixos.org из flake.nix и переносится на USB-носители);
#   iommu-prep          — подготовка гипервизора к пробросу RTX 5080: intel_iommu=on/iommu=pt
#                         в cmdline ядра, чёрный список nouveau, привязка vfio-pci, initramfs.
#                         ПЕРЕЗагрузка узла НЕ выполняется автоматически (ALLOW_REBOOT=1 — явно);
#   provision           — основной поток: мост vmbr221 + NAT + клонирование ВМ 221..225 из шаблона.
#
# Блокеры, выявленные на стенде pve-14 (10.55.10.14) 02.12.2026, и их закрытие:
#   1) нет золотого шаблона VMID 9001 в qm list и /var/lib/vz/template/iso -> bootstrap-template / import-template;
#   2) канал channels.nixos.org = 0 bytes/sec (таймаут), Debian ~123 КБ/с       -> preflight замеряет оба
#      канала; при мёртвом NixOS используется import-template (офлайн-образ) — качать гигабайты
#      бинарного кэша Nix по каналу ~1 Мбит/с невозможно;
#   3) в /proc/cmdline нет intel_iommu=on, RTX 5080 занята nouveau, а не vfio-pci  -> iommu-prep +
#      однократная перезагрузка гипервизора (внепланово не выполняется никогда).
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
NIXOS_QCOW2_URL="${NIXOS_QCOW2_URL:-https://channels.nixos.org/nixos-25.11/latest-nixos-minimal-x86_64-linux.qcow2}"
DEBIAN_MIRROR_URL="${DEBIAN_MIRROR_URL:-https://deb.debian.org/debian/dists/bookworm/Release}"
CHANNEL_SAMPLE_SECONDS="${CHANNEL_SAMPLE_SECONDS:-5}"
CHANNEL_MIN_BYTES_PER_SEC="${CHANNEL_MIN_BYTES_PER_SEC:-10240}"   # 10 КБ/с — нижний порог живого канала
ALLOW_REBOOT="${ALLOW_REBOOT:-0}"
KEEP_DOWNLOADED_QCOW2="${KEEP_DOWNLOADED_QCOW2:-0}"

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

# Замер средней скорости загрузки (байт/с) за CHANNEL_SAMPLE_SECONDS; 0 при недоступности.
http_sample_speed() {
    local url="$1"
    local speed
    speed="$(curl -LsS -o /dev/null --max-time "${CHANNEL_SAMPLE_SECONDS}" \
        -w '%{speed_download}' "${url}" 2>/dev/null)" || true
    printf '%s' "${speed:-0}"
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
        --ide2 "${STORAGE_POOL}:cloudinit" \
        --scsi0 "${STORAGE_POOL}:0,import-from=${qcow2_path},discard=on,ssd=1"

    qm set "${TEMPLATE_VMID}" --boot "order=scsi0"
    qm template "${TEMPLATE_VMID}"
    log_info "Золотой шаблон NixOS 25.11 VM ${TEMPLATE_VMID} создан (UEFI/q35, cloudinit, 2 vCPU / 2 ГБ)."
}

cmd_preflight() {
    local failures=0

    log_info "=== Preflight узла ${PVE_NODE}: диагностика 3 блокеров стенда А2.2 ==="

    # --- Блокер 1: золотой шаблон NixOS VMID 9001 ---
    if qm status "${TEMPLATE_VMID}" >/dev/null 2>&1; then
        log_info "[OK] Золотой шаблон NixOS VM ${TEMPLATE_VMID} присутствует."
    else
        log_warn "[FAIL] Шаблон VM ${TEMPLATE_VMID} отсутствует (qm list пуст, ${ISO_DIR} без образа)."
        log_warn "       -> ./$(basename "$0") bootstrap-template   (если channels.nixos.org живой)"
        log_warn "       -> ./$(basename "$0") import-template /путь/nixos-25.11.qcow2   (офлайн-путь)"
        failures=$((failures + 1))
    fi

    # --- Блокер 2: каналы загрузки NixOS и Debian ---
    local nix_speed nix_kbps deb_speed deb_kbps
    nix_speed="$(http_sample_speed "${NIXOS_QCOW2_URL}")"
    nix_kbps="$(awk -v s="${nix_speed}" 'BEGIN {printf "%.0f", s / 1024}')"
    if (( $(awk -v s="${nix_speed}" -v min="${CHANNEL_MIN_BYTES_PER_SEC}" 'BEGIN {print (s >= min) ? 1 : 0}') )); then
        log_info "[OK] Канал NixOS (channels.nixos.org): ~${nix_kbps} КБ/с — bootstrap-template реален."
    else
        log_warn "[FAIL] Канал NixOS (channels.nixos.org): ${nix_kbps} КБ/с за ${CHANNEL_SAMPLE_SECONDS} с (0 = таймаут)."
        log_warn "       Скачивание qcow2 (~1 ГБ) и бинарного кэша нереально -> используйте import-template:"
        log_warn "       соберите образ из flake.nix на машине с доступом к cache.nixos.org и перенесите на USB."
        failures=$((failures + 1))
    fi
    deb_speed="$(http_sample_speed "${DEBIAN_MIRROR_URL}")"
    deb_kbps="$(awk -v s="${deb_speed}" 'BEGIN {printf "%.0f", s / 1024}')"
    log_info "[INFO] Контрольный канал Debian (deb.debian.org): ~${deb_kbps} КБ/с."

    # --- Блокер 3: IOMMU/VFIO и драйвер RTX 5080 ---
    if iommu_active; then
        log_info "[OK] IOMMU активен (флаг в /proc/cmdline, группы /sys/kernel/iommu_groups не пусты)."
    else
        log_warn "[FAIL] IOMMU выключен: в /proc/cmdline нет intel_iommu=on / amd_iommu=on или группы IOMMU пусты."
        log_warn "       -> ./$(basename "$0") iommu-prep, затем ОДНА перезагрузка гипервизора."
        failures=$((failures + 1))
    fi
    local driver
    driver="$(gpu_driver_in_use)"
    case "${driver}" in
        vfio-pci)
            log_info "[OK] RTX 5080 (PCIe ${RTX5080_PCI_ADDR}) занята vfio-pci — проброс в vm-221 возможен."
            ;;
        nouveau)
            log_warn "[FAIL] RTX 5080 занята драйвером nouveau, а не vfio-pci."
            log_warn "       -> ./$(basename "$0") iommu-prep, затем ОДНА перезагрузка гипервизора."
            failures=$((failures + 1))
            ;;
        *)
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
    if (( failures == 0 )); then
        log_info "=== Вердикт: узел ГОТОВ. Запускайте: ./$(basename "$0") provision ==="
    else
        log_err "=== Вердикт: ${failures} блокер(ов). Устраните по подсказкам выше, затем повторите preflight. ==="
        exit 1
    fi
}

cmd_bootstrap_template() {
    mkdir -p "${ISO_DIR}"
    local target="${ISO_DIR}/nixos-25.11-minimal-x86_64-linux.qcow2"

    log_info "Замер канала NixOS перед скачиванием (~1 ГБ qcow2)..."
    local speed
    speed="$(http_sample_speed "${NIXOS_QCOW2_URL}")"
    if (( $(awk -v s="${speed}" -v min="${CHANNEL_MIN_BYTES_PER_SEC}" 'BEGIN {print (s >= min) ? 1 : 0}') )); then
        log_info "Канал живой — начинаю скачивание ${NIXOS_QCOW2_URL}"
    else
        log_err "Канал NixOS мёртв (${speed} Б/с за ${CHANNEL_SAMPLE_SECONDS} с). Скачивание прервано."
        log_err "Используйте офлайн-путь: соберите qcow2 из flake.nix на машине с доступом к cache.nixos.org"
        log_err "и запустите: ./$(basename "$0") import-template /путь/к/nixos.qcow2"
        exit 1
    fi

    curl -L --fail --retry 3 --retry-delay 5 -o "${target}" "${NIXOS_QCOW2_URL}"

    create_template_from_qcow2 "${target}" "nixos-25.11-golden-a2-2"

    if [[ "${KEEP_DOWNLOADED_QCOW2}" != "1" ]]; then
        rm -f "${target}"
    fi
}

cmd_import_template() {
    local qcow2_path="${1:-}"
    if [[ -z "${qcow2_path}" || ! -f "${qcow2_path}" ]]; then
        log_err "Укажите существующий файл образа: ./$(basename "$0") import-template /путь/nixos-25.11.qcow2"
        log_err "Офлайн-сборка образа из flake.nix (на машине с доступом к cache.nixos.org):"
        log_err "  nix build '.#nixosConfigurations.vm-221-smev-ai-guard-gpu.config.system.build.vm'"
        log_err "и перенос result/nixos.qcow2 на узел по USB."
        exit 1
    fi
    create_template_from_qcow2 "${qcow2_path}" "nixos-25.11-golden-a2-2"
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

cmd_provision() {
    log_info "Проверка наличия золотого шаблона NixOS 25.11 (VMID=${TEMPLATE_VMID})..."
    if ! qm status "${TEMPLATE_VMID}" >/dev/null 2>&1; then
        log_err "Шаблон VM ${TEMPLATE_VMID} не найден. Выполните один из путей создания:"
        log_err "  ./$(basename "$0") bootstrap-template   (канал channels.nixos.org живой)"
        log_err "  ./$(basename "$0") import-template /путь/nixos.qcow2   (офлайн-путь)"
        exit 1
    fi

    if ! iommu_active; then
        log_warn "IOMMU выключен — ВМ 221 с пробросом RTX 5080 НЕ стартует."
        log_warn "Сначала: ./$(basename "$0") iommu-prep + перезагрузка узла. Продолжаю без GPU..."
    elif [[ "$(gpu_driver_in_use)" != "vfio-pci" ]]; then
        log_warn "RTX 5080 занята драйвером '$(gpu_driver_in_use)' — проброс в ВМ 221 стартует только после iommu-prep и перезагрузки."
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

        log_info "Конфигурирование ресурсов ВМ ${vmid}: ${cores} vCPU, ${memory_mb} МБ RAM, IP ${ip_addr}..."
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

        qm resize "${vmid}" scsi0 "${disk_gb}G" || true

        if [[ -f "${SSH_PUBKEY_FILE}" ]]; then
            qm set "${vmid}" --sshkeys "${SSH_PUBKEY_FILE}"
        fi

        if [[ "${attach_gpu}" == "true" ]]; then
            log_info "Проброс видеокарты NVIDIA RTX 5080 (PCIe ${RTX5080_PCI_ADDR}) в ВМ ${vmid}..."
            qm set "${vmid}" \
                --machine q35 \
                --bios ovmf \
                --hostpci0 "${RTX5080_PCI_ADDR},pcie=1,rombar=1,x-vga=0"
        fi

        log_info "Запуск ВМ ${vmid} (${name})..."
        qm start "${vmid}" || true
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

    log_info "Ожидание готовности QEMU Guest Agent на ВМ 221..225..."
    for vmid in 221 222 223 224 225; do
        for attempt in $(seq 1 30); do
            if qm agent "${vmid}" ping >/dev/null 2>&1; then
                log_info "ВМ ${vmid} в сети и отвечает на команды."
                break
            fi
            sleep 2
        done
    done

    log_info "Стенд Команды А2.2 (VM 221..225) успешно развёрнут на узле ${PVE_NODE}!"
}

usage() {
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

main() {
    local mode="${1:-preflight}"
    case "${mode}" in
        preflight)          check_root; cmd_preflight ;;
        bootstrap-template) check_root; cmd_bootstrap_template ;;
        import-template)    check_root; cmd_import_template "${2:-}" ;;
        iommu-prep)         check_root; cmd_iommu_prep ;;
        provision)          check_root; cmd_provision ;;
        *)                  usage; exit 1 ;;
    esac
}

main "$@"
