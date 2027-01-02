# Outbound proxy

Invoker Patch works without direct internet access when an HTTP proxy is available. There are three separate connections, and each has its own setting.

| Connection | Set it |
|---|---|
| Server and worker to the internet: CVE feeds, the look for a newer release, chat and webhook notifications, integrations, single sign-on, [external checks](external-checks.md) | *Settings > Outbound proxy* |
| Agent to the Invoker Patch server (TCP 8443 and HTTPS) | `proxy` in `agent.toml` on the host |
| Package manager on the host to its repositories | `package_proxy` in `agent.toml`, or `dnf.conf` and apt's own configuration |

If hosts reach the server directly, they need only the last one, or an internal mirror.

## Server and worker

*Settings > Outbound proxy* needs `settings.write`. The change applies to new connections, at once in the API and within 15 seconds in the worker, without a restart. A feed download that is already running finishes on its open connection.

- **Address**: `http://proxy.example.com:3128`. `https://` also works when the proxy has a publicly trusted certificate. SOCKS is not supported.
- **User and password** are optional (Basic authentication). The password is encrypted like other credentials, never shown again, and needed again when the address or the user changes.
- **Reached without the proxy**: names (with everything below them), IP addresses and networks. Private networks are filled in for a new setting. Names are not looked up, so add internal servers such as Zabbix or Wazuh by name.
- **Test the saved setting** asks for the CISA KEV feed and shows whether the request went through the proxy.

HTTPS is tunnelled with `CONNECT`: the proxy sees the name of the server, not the content. A proxy that opens HTTPS with its own certificate is not supported for the feeds.

Without this setting, `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` in the environment count, as in earlier versions. The installer writes `HTTPS_PROXY` for you when it is set during the installation.

Not covered: **email (SMTP)**, which connects to your mail server directly; the optional **OpenBao** connection, which is made before the settings can be read and follows only the environment; and `docker pull`, which has its own proxy setting.

[Network devices](network-devices.md) are read over UDP and never go through the proxy.

External checks that are not HTTP (ports, certificates, WHOIS) use a `CONNECT` tunnel to the port in question, which many proxies allow only for 443. They need a proxy address with `http://`. For WHOIS and for customers other than the operator the server looks the name up itself and gives the proxy the address, so it needs a DNS that knows public names. Add internal names and networks to *Reached without the proxy*, or the proxy is asked for them.

Allow these hosts on the proxy, port 443: see the feed addresses in [CVE intelligence](cve-intelligence.md), plus the servers of your notification channels. Domain checks need `data.iana.org` and the registry of each domain, such as `rdap.pandi.id` for `.id`.

## Agents

New host, or one that is enrolled already (`--upgrade` keeps its identity):

```bash
sudo ./install-agent.sh --upgrade --binary ./invoker-agent \
    --proxy http://proxy.example.com:3128 \
    --package-proxy http://proxy.example.com:3128 \
    --no-proxy localhost,mirror.example.com
```

Leave out what you do not need. An empty value (`--proxy ""`) removes a setting. With a password in the address, use the variables `INVOKER_AGENT_PROXY` and `INVOKER_PACKAGE_PROXY` instead, so it does not show in the process list, and encode special characters (`%40` for `@`). The script then makes `agent.toml` readable by root only.

- The agent's connection stays mutual TLS from end to end. The proxy must allow `CONNECT` to port 8443 and must not open the connection.
- The package manager gets the proxy through its environment. A proxy in `dnf.conf`, a repository file or apt's configuration wins. It applies only when the agent runs the package manager, not to your own `dnf` or `apt` commands.
- `--no-proxy` takes names and addresses. Networks such as `10.0.0.0/8` count for the connection to the server, but older versions of dnf and apt ignore them: add the name of your mirror.
- The script checks the new configuration before it replaces anything. `invoker-agent check-config` does the same after a change by hand.
- The settings are only on the host. The server cannot see or change them, so nobody can redirect a host's packages from the dashboard.

`invoker-agent status` shows the proxy in use.

## When it does not work

| Message | Meaning |
|---|---|
| `proxy authorization required`, HTTP 407 | User or password is missing or wrong |
| `unsuccessful tunnel`, HTTP 403 | The proxy does not allow this host or port |
| `invalid peer certificate` | The proxy opens HTTPS; exempt the host there |
| `dns error` for the proxy | The server cannot resolve the proxy's name |

## API

`GET`, `PUT /api/v1/proxy` and `POST /api/v1/proxy/test`. The audit log records `proxy.update` and `proxy.test`, without the password.
