# Docker monitoring

Hosts with Docker report their containers and images with every inventory. *Infrastructure > Containers* lists the containers of all hosts, and the *Docker* tab of a host adds its images. There is nothing to configure; the host needs the agent of 0.5.0 or later.

It is read-only. Invoker Patch never starts, stops, pulls or removes anything in Docker. A Docker service that was stopped stays stopped: the agent asks systemd first and does not touch the socket, which would start it. The last known containers then stay in the list, marked as possibly out of date.

## What it tells you

- **State and health.** *Unhealthy* means the container fails its own health check. A container without a health check is only shown as running.
- **Old images.** A container whose image has no tag any more usually runs an old image: a newer one was pulled under the same name, but the container was not created again. The build date of the image shows its age.
- **Images without a container.** The size shown is the most that removing them can free, because images share layers.

The alert `host.container_unhealthy` is raised for each container that fails its health check or keeps restarting, and closes when it has run for 15 minutes without a problem, stops or is removed. A container that crashes again and again therefore keeps one alert. After such a change the agent sends its inventory early, at most every five minutes. A container that is stopped raises no alert, because Docker does not say if that was intended.

## Limits

- Packages **inside** images are not scanned, and registries are not asked for newer images.
- At most 1,000 containers and 1,000 images per host.
- Only the system-wide Docker engine is read: no rootless Docker, Kubernetes or containerd. Podman is seen only where it provides `/run/docker.sock`.

API: `GET /api/v1/containers` and `GET /api/v1/hosts/{id}/docker`, both with `inventory.read`.
