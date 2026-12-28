# Docker monitoring

Hosts with Docker report their containers and images with every inventory. The *Containers* page lists the containers of all hosts, and the *Docker* tab of a host adds its images. There is nothing to configure; the host needs the agent of 0.5.0 or later, and 0.8.0 for CPU and memory.

It is read-only. Invoker Patch never starts, stops, pulls or removes anything in Docker. A Docker service that was stopped stays stopped: the agent asks systemd first and does not touch the socket, which would start it. The last known containers then stay in the list, marked as possibly out of date.

## What it tells you

- **State and health.** *Unhealthy* means the container fails its own health check. A container without a health check is only shown as running.
- **Old images.** A container whose image has no tag any more usually runs an old image: a newer one was pulled under the same name, but the container was not created again. The build date of the image shows its age.
- **Images without a container.** The size shown is the most that removing them can free, because images share layers.

- **CPU and memory.** What each running container uses, with a history of up to 90 days: choose its name. *Order* puts the highest use first.

The alert `host.container_unhealthy` is raised for each container that fails its health check or keeps restarting, and closes when it has run for 15 minutes without a problem, stops or is removed. A container that crashes again and again therefore keeps one alert. After such a change the agent sends its inventory early, at most every five minutes. A container that is stopped raises no alert, because Docker does not say if that was intended.

## CPU and memory

The agent reads them once a minute from the control groups of the kernel, version 1 or 2, together with the metrics of the host. Docker is only asked for the names, when a container appears and every 10 minutes.

- **CPU** is the share of all processor time of the host: on 4 cores, a container that keeps one core busy uses 25 %. `docker stats` shows 100 % for the same.
- **Memory** leaves out file cache that the kernel can take back at once, as `docker stats` does. With a limit, its share is shown too, in red from 90 %: at 100 % the kernel ends the container.
- The history goes by name. A container that is created again, for example with a newer image, continues it.
- No alert is raised from these figures yet. Network and disk traffic of a container are not measured.

A row of the history covers 5 minutes, and one hour in the figures that are kept longer ([retention](retention.md)). A host reports at most 200 running containers, those with the most memory.

## Limits

- Packages **inside** images are not scanned, and registries are not asked for newer images.
- At most 1,000 containers and 1,000 images per host.
- Only the system-wide Docker engine is read: no rootless Docker, Kubernetes or containerd. Podman is seen only where it provides `/run/docker.sock`.

API: `GET /api/v1/containers` and `GET /api/v1/hosts/{id}/docker`, both with `inventory.read`; CPU and memory in them need `metrics.read` too. `GET /api/v1/hosts/{id}/containers/history?name=&range=` needs both.
