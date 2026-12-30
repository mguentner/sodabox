{ nixpkgs, sodabox }:
{ pkgs, lib, ... }:
let
  soda = lib.getExe sodabox;
  guest = import ../guest/mkGuest.nix {
    guestDir = ./guest;
    system = pkgs.stdenv.hostPlatform.system;
    nixpkgs = nixpkgs.outPath;
  };

  fakeNixBuild = pkgs.writeShellScript "fake-nix-build" ''
    printf '%s\n' ${guest.kernel} ${guest.initrd} ${guest.store} ${guest.toplevel}
  '';

  fakeSsh = pkgs.writeShellScriptBin "fake-ssh" ''
    printf '%s\n' "$XDG_RUNTIME_DIR" "$@" > /tmp/sodabox-user-service-ssh-args
  '';
in
{
  name = "sodabox-user-service";

  nodes.machine = {
    imports = [ ../user-service.nix ];

    virtualisation = {
      memorySize = 4096;
      cores = 2;
      diskSize = 4096;
    };
    boot.kernelModules = [
      "kvm-amd"
      "kvm-intel"
    ];
    boot.kernelParams = lib.mkAfter [
      "clocksource=tsc"
      "tsc=reliable"
    ];

    users.users.alice = {
      uid = 1000;
      isNormalUser = true;
      # Do not boot a real VM in this focused test. The module still declares
      # linger=true; this test-only override keeps its unit from auto-starting.
      linger = lib.mkForce false;
    };

    sodabox = {
      examplevm = {
        enable = true;
        user = "alice";
        package = sodabox;
        cpus = 2;
        mem = "2048M";
        disk = "8G";
        persist = "full";
      };
      secondvm = {
        enable = true;
        user = "alice";
        package = sodabox;
        cpus = 1;
        mem = "1024M";
        disk = "4G";
        persist = "home";
      };
    };

    systemd.user.services."sodabox-examplevm".environment.SODABOX_NIX_BUILD =
      "${fakeNixBuild}";
    systemd.user.services."sodabox-secondvm".environment.SODABOX_NIX_BUILD =
      "${fakeNixBuild}";
  };

  testScript = ''
    machine.wait_for_unit("multi-user.target")

    unit = "/etc/systemd/user/sodabox-examplevm.service"
    text = machine.succeed(f"cat {unit}")
    assert "ConditionUser=alice" in text, text
    assert "WantedBy=default.target" in text, text
    assert "Restart=on-failure" in text, text
    assert "TimeoutStopSec=30" in text, text
    assert 'Environment="HOME=%h"' in text, text
    assert 'Environment="XDG_DATA_HOME=%h/.local/share"' in text, text
    assert 'Environment="XDG_CONFIG_HOME=%h/.config"' in text, text
    assert 'Environment="XDG_RUNTIME_DIR=%t"' in text, text
    assert "--foreground" in text, text
    assert ${builtins.toJSON "${pkgs.nix}/bin"} in text, text
    assert ${builtins.toJSON "${sodabox}/bin"} in text, text

    second_unit = "/etc/systemd/user/sodabox-secondvm.service"
    second_text = machine.succeed(f"cat {second_unit}")
    assert "ConditionUser=alice" in second_text, second_text
    assert "WantedBy=default.target" in second_text, second_text
    assert "secondvm" in second_text, second_text
    assert "--foreground" in second_text, second_text
    assert ${builtins.toJSON "${pkgs.nix}/bin"} in second_text, second_text
    assert ${builtins.toJSON "${sodabox}/bin"} in second_text, second_text
    second_pre_start = next(
        line for line in second_text.splitlines() if line.startswith("ExecStartPre=")
    )
    second_script = second_pre_start.split("=", 1)[1].strip()
    second_script_text = machine.succeed(f"cat {second_script}")
    assert "set -euo pipefail" in second_script_text, second_script_text
    assert "create secondvm" in second_script_text, second_script_text
    assert "--cpus 1" in second_script_text, second_script_text
    assert "--mem 1024M" in second_script_text, second_script_text
    assert "--disk 4G" in second_script_text, second_script_text
    assert "--persist home" in second_script_text, second_script_text
    assert "--profiles" not in second_script_text, second_script_text
    assert "--dotfiles" not in second_script_text, second_script_text

    pre_start = next(line for line in text.splitlines() if line.startswith("ExecStartPre="))
    script = pre_start.split("=", 1)[1].strip()
    script_text = machine.succeed(f"cat {script}")
    assert "set -euo pipefail" in script_text, script_text
    for arg in ["create", "examplevm", "--cpus", "--mem", "--disk", "--persist"]:
        assert arg in script_text, (arg, script_text)
    assert "--profiles" not in script_text, script_text
    assert "--dotfiles" not in script_text, script_text

    uid = machine.succeed("id -u alice").strip()
    runtime = f"/run/user/{uid}"
    machine.succeed(f"install -d -o alice -g \"$(id -gn alice)\" {runtime}")
    env = (
        f"HOME=/home/alice XDG_DATA_HOME=/home/alice/.local/share "
        f"XDG_CONFIG_HOME=/home/alice/.config XDG_RUNTIME_DIR={runtime}"
    )
    meta_path = "/home/alice/.local/share/sodabox/examplevm/meta.toml"

    first = machine.succeed(f"runuser -u alice -- env {env} {script} 2>&1")
    meta = machine.succeed(f"cat {meta_path}")
    for setting in ["cpus = 2", 'mem = "2048M"', 'disk = "8G"', 'persist = "full"']:
        assert setting in meta, (setting, meta)

    # A later create with different arguments must not rewrite existing state.
    machine.succeed(
        f"runuser -u alice -- env {env} " "${soda} create examplevm "
        "--cpus 7 --mem 7168M --disk 16G --persist none"
    )
    preserved = machine.succeed(f"cat {meta_path}")
    assert preserved == meta, (meta, preserved)

    repeated = machine.succeed(f"runuser -u alice -- env {env} {script} 2>&1")
    assert "metadata left as-is" in repeated, repeated
    assert machine.succeed(f"cat {meta_path}") == preserved

    second_meta_path = "/home/alice/.local/share/sodabox/secondvm/meta.toml"
    machine.succeed(f"runuser -u alice -- env {env} {second_script} 2>&1")
    second_meta = machine.succeed(f"cat {second_meta_path}")
    for setting in ["cpus = 1", 'mem = "1024M"', 'disk = "4G"', 'persist = "home"']:
        assert setting in second_meta, (setting, second_meta)

    # Use the same fallback directories as an interactive login. The fake SSH
    # client records the environment and arguments without opening a session.
    machine.succeed(f"runuser -u alice -- mkdir -p {runtime}/sodabox/examplevm")
    machine.succeed(
        f"runuser -u alice -- sh -c 'printf dummy > "
        f"/home/alice/.local/share/sodabox/sodabox_ed25519; "
        f"printf \"127.0.0.1:3522\\n\" > {runtime}/sodabox/examplevm/ssh.endpoint'"
    )
    machine.succeed(
        f"runuser -u alice -- env -u XDG_DATA_HOME -u XDG_CONFIG_HOME "
        f"HOME=/home/alice XDG_RUNTIME_DIR={runtime} "
        "SODABOX_SSH=${fakeSsh}/bin/fake-ssh ${soda} ssh examplevm -- true"
    )
    args = machine.succeed("cat /tmp/sodabox-user-service-ssh-args")
    assert runtime in args, args
    assert "/home/alice/.local/share/sodabox/sodabox_ed25519" in args, args
    assert "sodabox-examplevm" in args, args
    assert "root@127.0.0.1" in args, args
    assert "3522" in args, args

    machine.succeed(
        f"runuser -u alice -- rm -f /home/alice/.local/share/sodabox/sodabox_ed25519 "
        f"/home/alice/.local/share/sodabox/sodabox_ed25519.pub "
        f"{runtime}/sodabox/examplevm/ssh.endpoint"
    )
    machine.succeed("loginctl enable-linger alice")
    user_systemctl = (
        f"runuser -u alice -- env XDG_RUNTIME_DIR={runtime} "
        f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus systemctl --user"
    )
    machine.wait_until_succeeds(
        f"{user_systemctl} is-active sodabox-examplevm.service",
        timeout=900,
    )
    machine.wait_until_succeeds(
        f"runuser -u alice -- env HOME=/home/alice "
        f"XDG_DATA_HOME=/home/alice/.local/share XDG_CONFIG_HOME=/home/alice/.config "
        f"XDG_RUNTIME_DIR={runtime} ${soda} ssh examplevm -- true",
        timeout=900,
    )
    machine.succeed(f"{user_systemctl} restart sodabox-examplevm.service")
    machine.wait_until_succeeds(
        f"{user_systemctl} is-active sodabox-examplevm.service",
        timeout=900,
    )
    machine.wait_until_succeeds(
        f"runuser -u alice -- env HOME=/home/alice "
        f"XDG_DATA_HOME=/home/alice/.local/share XDG_CONFIG_HOME=/home/alice/.config "
        f"XDG_RUNTIME_DIR={runtime} ${soda} ssh examplevm -- true",
        timeout=900,
    )
    pid = machine.succeed(
        f"{user_systemctl} show -p MainPID --value sodabox-examplevm.service"
    ).strip()
    for setting in [
        "HOME=/home/alice",
        "XDG_DATA_HOME=/home/alice/.local/share",
        "XDG_CONFIG_HOME=/home/alice/.config",
        f"XDG_RUNTIME_DIR={runtime}",
        "SODABOX_NIX_BUILD=${fakeNixBuild}",
    ]:
        machine.succeed(f"grep -zFxq '{setting}' /proc/{pid}/environ")
    assert machine.succeed(f"ps -o user= -p {pid}").strip() == "alice"
  '';
}
