# Several API servers

One server is enough for most installations ([capacity](../operations/capacity.md)). A second one keeps the dashboard and
the hosts connected while the other restarts or fails. PostgreSQL stays a single one: use the replication or the
managed service that you trust.

## Set up

1. Install the first server as usual and start it once. It creates the keys.
2. Copy `/var/lib/invoker/pki` and `/var/lib/invoker/secrets` to the second server over a safe way, with owner `invoker` and
   mode 0600 for the files. Copy the configuration too. Only then start it: **a server without these keys, or with
   others, does not start.** A worker on its own machine needs `secrets` only.
3. Use the same version everywhere, and the same `agent.public_endpoint`, which is the address of the balancer.
4. Put a balancer in front. The agent port must be passed on **as TCP**, because hosts prove themselves with their
   certificate to the API server itself.

```nginx
# In http { }: the dashboard and the API. Put the rest of deploy/nginx/invoker-patch.conf around it.
upstream invoker_api {
    server 10.0.0.11:8080 max_fails=1 fail_timeout=5s;
    server 10.0.0.12:8080 max_fails=1 fail_timeout=5s;
}
#   location / { proxy_pass http://invoker_api; proxy_connect_timeout 2s; ... }

# Beside http { }: the agent channel. Needs the stream module (libnginx-mod-stream, nginx-mod-stream).
stream {
    upstream invoker_agents {
        server 10.0.0.11:8443 max_fails=1 fail_timeout=5s;
        server 10.0.0.12:8443 max_fails=1 fail_timeout=5s;
    }
    server { listen 8443; proxy_connect_timeout 2s; proxy_pass invoker_agents; }
}
```

Users can move between the servers at any time; no sticky sessions are needed. Between the balancer and port 8080
there is no encryption: keep that network private. PostgreSQL needs `database.max_connections` and one more for each
API server, and `database.max_connections` for each worker, below its own `max_connections`.

## What each server keeps for itself

Limits of enrollment, of events for each source, and of searches and inventories at the same time. With two servers
twice as much is let through. Wrong passwords and codes are counted together. The agent channel sees the address of the balancer
instead of that of the host. A syslog port is opened by each server that has it configured.

## Upgrade

Take a [backup](../operations/disaster-recovery.md) first. Stop all servers and workers but one, upgrade that one, let it
migrate the database, then upgrade and start the others. Running two versions together is not tested.

## Try it

`sudo tests/failure/run.py --faults` starts two servers, two workers, nginx and PostgreSQL on this machine, in a directory
of its own, kills parts of them under load and restores a backup. It runs in CI for every change.
