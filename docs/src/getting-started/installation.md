# Installation

Torii ships as two independent binaries tailored to different roles in your network:

- **Torii (Edge Gateway):** Runs on a Linux edge host as a hardened [systemd](https://systemd.io/) service with eBPF/XDP capabilities.
- **Shinshi (Origin Sidecar):** Runs on internal hosts or as containers as an unprivileged reverse-tunnel with zero inbound ports or kernel capabilities.

> [!NOTE]
> Native distribution packages (`apt`, `dnf`, `pacman`) are not published. Use the automated installer script, GitHub Releases, or build from source.

---

## Automated Installer Script **(Recommended)**

The unified `install.sh` script creates the isolated service user (`torii` or `shinshi`), sets zero trust file ownership (`root:torii` / `0640`), installs the `systemd` service file, and configures `/etc/torii/.env` or `/etc/shinshi/token`.

### 1. Torii

```bash
curl -fsSL https://raw.githubusercontent.com/Ejz9/torii/main/install/install.sh | sudo bash -s -- torii
```

> [!NOTE]
> The script will list active network interfaces and prompt you for the interface to attach XDP to (or pass `--interface eth0` non-interactively).

### 2. Shinshi

Generate an enrollment token from Torii (e.g. `sudo torii tunnel -n my-backend`), then install and connect Shinshi in one step:

```bash
curl -fsSL https://raw.githubusercontent.com/Ejz9/torii/main/install/install.sh | sudo bash -s -- shinshi --token <ENROLLMENT_TOKEN>
```

> [!TIP]
> If `--token` is omitted, the script prompts for it or configures the service so you can populate `/etc/shinshi/token` later.

## Build From Source

The cargo workspace builds both Torii bundled with Kekkai (eBPF bytecode linked automatically) and Shinshi simultaneously.

### Prerequisites

 **Rust Toolchain:**

1. Install the standard stable Rust toolchain for the gateway:
     [How to install Rust](https://doc.rust-lang.org/book/ch01-01-installation.html)
2. Install the nightly toolchain, and source components for eBPF compilation:

    ```bash
    rustup toolchain install nightly
    rustup component add rust-src --toolchain nightly
    ```

3. [Aya](https://aya-rs.dev/) compiles eBPF bytecode using [bpf-linker](https://github.com/aya-rs/bpf-linker):

    ```bash
    cargo install bpf-linker
    ```

### Compilation

Clone the repository and build in release mode:

``` bash
git clone https://github.com/Ejz9/torii.git
cd torii

cargo build --release
```

The resulting binaries are output to `target/release/torii` and `target/release/shinshi`.

### Deploying

The installer script can be used locally from the repository root to automatically configure the configuration, service file, and local builds. Otherwise follow the [manual Torii setup](./installation.md#manual-gateway-setup) or [manual Shinshi setup](./installation.md#manual-sidecar-setup).

```bash
sudo bash install/install.sh torii
# or on a backend host
sudo bash install/install.sh shinshi --token <ENROLLMENT_TOKEN>
```

## GitHub Direct Download (Manual Deployment)

Pre-compiled binaries are published on the [GitHub Releases](https://github.com/Ejz9/torii/releases) page (`torii-linux-x86_64`, `shinshi-linux-x86_64`, `shinshi-linux-aarch64`).

### Manual Gateway Setup

Torii uses `/etc/torii` and `/var/lib/torii` for its configuration and persistent state. Following the principle of least privilege:

1. **Install the binary and create the service user:**

    ```bash
    sudo install -m 755 torii-linux-x86_64 /usr/local/bin/torii
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin torii
    ```

2. **Create configuration & state directories:**

    ```bash
    sudo mkdir -p /etc/torii /var/lib/torii
    sudo chown root:torii /etc/torii && sudo chmod 750 /etc/torii
    sudo chown -R torii:torii /var/lib/torii && sudo chmod 700 /var/lib/torii
    ```

3. **Add configuration & environment:**

    - Save [config.toml](https://github.com/Ejz9/torii/blob/main/install/config.toml) to `/etc/torii/config.toml` (`root:torii`, `0640`).
    - Create `/etc/torii/.env` (`root:torii`, `0640`) with `INTERFACE=<nic>`.

4. **Start Torii:**

    - **As a `systemd` service:** Save `torii.service` to `/etc/systemd/system/torii.service`, then run:

        ```bash
        sudo systemctl daemon-reload
        sudo systemctl enable --now torii
        ```

    - **Directly via CLI (for testing):**

        ```bash
        sudo torii start -c <CONFIG_PATH> # e.g /etc/torii/config.toml
        ```

### Manual Sidecar Setup

1. **Install the binary & create the service user:**

    ```bash
    sudo install -m 755 shinshi-linux-x86_64 /usr/local/bin/shinshi
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin shinshi
    ```

2. **Create configuration & state directories:**

    ```bash
    sudo mkdir -p /etc/shinshi /var/lib/shinshi/certs
    sudo chown root:shinshi /etc/shinshi && sudo chmod 750 /etc/shinshi
    sudo chown -R shinshi:shinshi /var/lib/shinshi && sudo chmod 700 /var/lib/shinshi
    ```

3. **Start Shinshi:**

    - **As a [systemd](https://systemd.io/) service:** Save your enrollment token to `/etc/shinshi/token` (`root:shinshi`, `0640`), save `shinshi.service` to `/etc/systemd/system/shinshi.service`, then run:

        ```bash
        sudo systemctl daemon-reload
        sudo systemctl enable --now shinshi
        ```

    - **Directly via CLI:**

        ```bash
        shinshi start --token <ENROLLMENT_TOKEN>
        ```

## Service File References

The installer automatically deploys these hardened files:

### torii.service

```ini
{{#include ../../../install/torii.service}}
```

### shinshi.service

```ini
{{#include ../../../install/shinshi.service}}
```
