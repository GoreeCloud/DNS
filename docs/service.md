# Running it as a service

For Linux, with systemd or in containers. GoreeCloud DNS is a development version and runs nowhere yet. These files are tested on a throwaway computer in CI. Before it answers for a whole home, the DNS service that is there now needs a tested way back.

## Install

```sh
# Unbound, which checks DNSSEC. Needs a C compiler, libssl-dev and libexpat1-dev.
sudo packaging/unbound/build.sh /opt/gcdns

# The resolver, with the Codi compiler
codi build src/dns/server.codi -o gcdns
codi build src/dns/lists.codi -o gcdns-lists
sudo packaging/systemd/install.sh ./gcdns ./gcdns-lists

# Look at the settings, then start both
sudo systemctl enable --now gcdns-unbound gcdns
dig @127.0.0.1 -p 5300 example.com +dnssec

# If the settings have lists from websites: fetch them now, and then once a day
sudo systemctl start gcdns-lists
sudo systemctl enable --now gcdns-lists.timer
```

Installing starts nothing, and changes no DNS settings of the computer. At first, only the computer itself may ask, on port 5300. Who else may ask is up to `/etc/gcdns/gcdns.json`, see [forwarding](forwarding.md).

| Place | What is there |
| --- | --- |
| `/opt/gcdns` | The programs |
| `/etc/gcdns/gcdns.json` | Settings of the resolver. Only the administrator can read them |
| `/etc/gcdns/unbound.conf` | Settings of Unbound |
| `/etc/gcdns/lists` | Lists of names that you write yourself. The resolver has to be able to read them |
| `/var/lib/gcdns-lists` | Lists of names to block that were [fetched](filters.md) |
| `/var/lib/gcdns-unbound` | The key of the root, which Unbound renews by itself |

## In a container instead

`packaging/container` builds both programs from source into one image, with fixed revisions. `trial.yaml` runs them for a trial next to a DNS service that is in use: no port is opened on the computer, no device can ask, and a third container asks for well-known names and counts.

```sh
export REVISION=$(git rev-parse --short=12 HEAD)
docker build -f packaging/container/Dockerfile --target service -t goreecloud-dns:$REVISION .
docker build -f packaging/container/Dockerfile --target asker -t goreecloud-dns-asker:$REVISION .
docker compose -f packaging/container/trial.yaml up -d
docker logs -f goreecloud-dns-trial-asker-1            # one line for every hour, and one for every failure
docker compose -f packaging/container/trial.yaml down -v   # takes everything away again
```

Each program runs as a user of its own, without any rights, and can't write anywhere except to the folder of the root key.

## Update and way back

- **Update:** build again and run `install.sh` again, then `systemctl restart gcdns`. Settings stay as they are.
- **Back to the version before:** `sudo mv /opt/gcdns/bin/gcdns.before /opt/gcdns/bin/gcdns`, then restart.
- **Remove:** `sudo packaging/systemd/install.sh --remove`. Settings, lists and the root key stay.

Unbound does not update itself. Whoever runs it has to follow its [advisories](https://nlnetlabs.nl/projects/unbound/security-advisories/).

## What the services may do

`gcdns` runs as a user that can't sign in, and Unbound as one that exists only while it runs. They see no home folders, can't write to the system, can't get new rights, and are limited in memory. `gcdns` may open port 53 and nothing more, and sees none of the settings of the computer except its own. Unbound has no rights at all, and one folder of its own. `gcdns-lists` is the only one that calls websites. It runs once a day, and can write to one folder, which `gcdns` can only read. Both come back when they crash.

If Unbound does not run, `gcdns` gives only what was checked before. It never falls back to unchecked answers.

## How it is tested

`tests/service/installed.py` installs both, asks through them over UDP, TCP and IPv6, looks at the rights of the running programs, kills each of them, takes Unbound away, gives wrong settings, opens port 53, fetches a list, updates and removes everything. It needs a computer that is thrown away afterwards.
