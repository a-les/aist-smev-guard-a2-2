# nixos/vms/vm-221-smev-ai-guard-gpu.nix
# VM 221: Главный шлюз безопасности СМЭВ-Guard + GPU RTX 5080 (Селезнева О. С. + Панфилов А. В.)
{ config, pkgs, lib, ... }:
{
  system.stateVersion = "25.11";
  networking.hostName = "vm-221-smev-ai-guard-gpu";
  networking.usePredictableInterfaceNames = false;
  networking.interfaces.eth0.ipv4.addresses = [{
    address = "10.221.0.21";
    prefixLength = 24;
  }];
  networking.defaultGateway = "10.221.0.1";
  # DNS лаборатории 120A-Lab — 10.55.10.254 (памятка студента; 10.55.10.X — серверы pve-XX)
  networking.nameservers = [ "10.55.10.254" "1.1.1.1" "8.8.8.8" ];

  # Драйвер NVIDIA Open Kernel Module для архитектуры Blackwell (RTX 5080 sm_120)
  services.xserver.videoDrivers = [ "nvidia" ];
  hardware.graphics.enable = true;
  hardware.nvidia = {
    modesetting.enable = true;
    open = true;
    nvidiaSettings = false;
    package = config.boot.kernelPackages.nvidiaPackages.production;
  };

  environment.systemPackages = with pkgs; [
    python312
    uv
    git
    z3
    open-policy-agent
    postgresql_16
    pciutils
    nvtopPackages.nvidia
    curl
    jq
  ];

  users.users.aistguard = {
    isSystemUser = true;
    group = "aistguard";
    home = "/var/lib/aist-smev-guard";
    createHome = true;
  };
  users.groups.aistguard = {};

  # Автоматическая инициализация /etc/aist-smev-guard/secrets.env (без зашитых в репо ключей)
  # и развёртывание исходного кода в /var/lib/aist-smev-guard из Nix-стора при активации системы.
  system.activationScripts.aistSmevGuardInit = {
    deps = [ "users" "groups" ];
    text = ''
      install -d -m 0750 -o root -g aistguard /etc/aist-smev-guard
      if [ ! -f /etc/aist-smev-guard/secrets.env ]; then
        AUDIT_KEY="$(${pkgs.openssl}/bin/openssl rand -hex 32)"
        VAULT_KEY="$(${pkgs.openssl}/bin/openssl rand -hex 32)"
        cat > /etc/aist-smev-guard/secrets.env <<EOF
AIST_AUDIT_HMAC_KEY=$AUDIT_KEY
AIST_MASTER_KEY_HEX=$VAULT_KEY
AIST_GUARD_DB_DSN=postgresql://aist_guard_app:AistGuard2026_Secret!@10.221.0.24:5432/aist_smev_vault
EOF
        chown root:aistguard /etc/aist-smev-guard/secrets.env
        chmod 0640 /etc/aist-smev-guard/secrets.env
      fi

      install -d -m 0755 -o aistguard -g aistguard /var/lib/aist-smev-guard
      if [ ! -f /var/lib/aist-smev-guard/src/api/main.py ]; then
        cp -a ${../..}/. /var/lib/aist-smev-guard/
        chmod -R u+rwX,go+rX,go-w /var/lib/aist-smev-guard
        chown -R aistguard:aistguard /var/lib/aist-smev-guard
      fi
    '';
  };

  systemd.services.aist-smev-guard-gateway = {
    description = "Щит-АИСТ / СМЭВ-Guard FastAPI Security Gateway (152-FZ PII + 3-Stage Prompt Shield + Z3)";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    environment = {
      AIST_ENV = "production";
      PYTHONPATH = "/var/lib/aist-smev-guard";
      UV_PYTHON = "${pkgs.python312}/bin/python3.12";
      UV_PYTHON_PREFERENCE = "only-system";
      LD_LIBRARY_PATH = "${pkgs.stdenv.cc.cc.lib}/lib:${pkgs.zlib}/lib";
      AIST_UPSTREAM_LLM_URL = "http://10.221.0.22:8000/v1/chat/completions";
      AIST_CANARY_TOKEN = "[CANARY-GOV-AIST-9F8A-2026]";
      OMP_NUM_THREADS = "4";
    };
    unitConfig = {
      ConditionPathExists = "/var/lib/aist-smev-guard/src/api/main.py";
    };
    serviceConfig = {
      User = "aistguard";
      Group = "aistguard";
      WorkingDirectory = "/var/lib/aist-smev-guard";
      # Секреты БД и мастер-ключ передаются через внешний файл /etc/aist-smev-guard/secrets.env
      EnvironmentFile = [ "-/etc/aist-smev-guard/secrets.env" ];
      # Ровно один воркер: хранилище токенов, журнал аудита и метрики — объекты памяти процесса.
      # С --workers 2 запрос «обращение -> детокенизация» попадает в чужой воркер и отклоняется (403).
      ExecStart = "${pkgs.uv}/bin/uv run uvicorn src.api.main:app --host 0.0.0.0 --port 8080 --workers 1";
      Restart = "always";
      RestartSec = "3s";
      NoNewPrivileges = true;
      PrivateTmp = true;
      ProtectSystem = "strict";
      ReadWritePaths = [ "/var/lib/aist-smev-guard" ];
    };
  };

  programs.nix-ld.enable = true;
  programs.nix-ld.libraries = with pkgs; [
    stdenv.cc.cc.lib
    zlib
  ];

  services.prometheus.exporters.node = {
    enable = true;
    port = 9100;
    enabledCollectors = [ "systemd" "cpu" "meminfo" "netdev" ];
  };

  networking.firewall = {
    enable = true;
    allowedTCPPorts = [ 22 8080 9100 ];
  };

  services.openssh = {
    enable = true;
    settings.PermitRootLogin = "prohibit-password";
    settings.PasswordAuthentication = false;
  };
}
