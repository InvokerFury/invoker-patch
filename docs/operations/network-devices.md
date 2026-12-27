# Network devices

The server reads switches, routers, firewalls, access points and other devices over
SNMP: whether they answer, the state of their ports, and the traffic and errors of
these. Find them under *Infrastructure → Network devices*. It only reads and never changes
anything on a device.

## Add a device

1. On the device, turn on SNMP with a login that can only read, and allow it from
   the address of the Invoker server alone.
2. Choose *Add device* and enter its address and login. The first result comes
   within a minute.
3. Open the device and choose *Watch* for the ports that matter, such as uplinks and
   servers, or *Watch all ports that are up*. Only watched ports raise an alert.

| Version | Login | Protection |
|---|---|---|
| 3 | user, password checked with SHA-1, SHA-256 or SHA-512, and a second password for AES-128, AES-256 or AES-256 as Cisco does it | encrypted, unless you choose no encryption |
| 2c | community | none: everyone on the way can read the community and the answers |

Use version 3 with encryption where the device has it. Version 1, MD5 and DES are not
offered. Passwords have at least 8 characters.

A community or password is stored sealed with the
[master key](../deployment/README.md) and is never shown again. It has to be entered
again when the address, port or login of a device changes.

A customer can have 100 devices. Each is read every 5 minutes, or as you choose from
every minute to every hour.

## What is read

- Name, description, location and running time (SNMPv2-MIB).
- Of each port (IF-MIB): name, description, speed, whether it is turned on, its
  state, bytes, packets, errors and discarded packets. The 64 bit counters are used
  where the port has them. With 32 bits, a fast port that is read seldom gives no rate
  instead of a wrong one. At most 512 ports for each device; the page says when there
  are more.

A port is known by its name, so it keeps its history when a restart gives it another
number. When a device no longer lists a port, the port is *Missing*. After 7 days it
is forgotten, unless it is watched.

Rates are means between two readings, by the clock of the device. After a restart of
the device, a change of its settings here or a long gap, the first reading gives none.
Traffic is kept only for ports that are up: in steps of 10 minutes for
`retention.metrics_days` (14), and by hour for `retention.metrics_hourly_days` (180).

## Alerts

| Kind | When | Ends |
|---|---|---|
| `network.device_down` | the device did not answer twice in a row | when it answers |
| `network.port_down` | a watched port is turned on but down or missing, twice in a row | when it is up, or turned off on the device |
| `network.port_errors` | at least 1% of the packets of a watched port, and at least 100, had errors in two readings in a row | after a reading with fewer |

After a first failure the device is read again within a minute. Alerts have the
severity of the device. While a device does not answer, alerts of its ports stay open
as they were, and so does an alert about errors while the port is down. All of them end when the device is deleted or turned off, and those of a
port when it is no longer watched.

## No answer

SNMP does not say what is wrong: many devices are silent about a wrong community, user
or password. Check in this order:

1. The device allows the address of the Invoker server, and UDP port 161 is open
   between them.
2. Version, user, community and passwords are the same on both sides, and so are the
   digest and the encryption.
3. For AES-256 on a Cisco device, choose *AES-256 (Cisco)*.

From the server, `snmpget -v2c -c <community> <address> 1.3.6.1.2.1.1.5.0` shows
whether SNMP works at all.

*Unknown* means that the server could not read its own settings of the device, mostly
because the master key changed. Enter the login again.

## From where

The worker reads the devices.

- The first customer, who runs the installation, can read internal addresses. Other
  customers reach public addresses only, unless `customers.private_destinations` is on.
- SNMP uses UDP and does not go through the [outbound proxy](proxy.md).

## Not covered

- Processor, memory, temperature, fans and power supplies: each maker has its own
  tables for them.
- Messages that devices send by themselves (traps). Their logs can come in as
  [security events](security-events.md) over syslog.
- Changes on a device, its configuration, and a map of the network.

## Permissions and API

`metrics.read` shows devices, `hosts.write` adds, changes, deletes and reads them and
chooses the watched ports. The audit log records `network_device.create`,
`network_device.update`, `network_device.delete` and `network_device.watch`, without
the login. Users limited to host groups do not see network devices.

```
GET    /api/v1/aiops/network-devices
POST   /api/v1/aiops/network-devices          {"name": "Core switch", "access": {"host": "192.0.2.10", "login": {"version": "v2c"}}, "secret": {"community": "..."}}
GET    /api/v1/aiops/network-devices/{id}
PUT    /api/v1/aiops/network-devices/{id}
DELETE /api/v1/aiops/network-devices/{id}
POST   /api/v1/aiops/network-devices/{id}/run
PUT    /api/v1/aiops/network-devices/{id}/ports     {"ports": [1, 2], "watched": true}
GET    /api/v1/aiops/network-devices/{id}/traffic   ?port=1&days=7
```

For version 3, `login` is `{"version": "v3", "user": "monitor", "digest": "sha256",
"cipher": "aes128"}` and `secret` is `{"password": "...", "cipher_password": "..."}`.
The worker counts `invoker_snmp_readings_total{result}`.
