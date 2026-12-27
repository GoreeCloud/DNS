# Running it as a service

For Linux with systemd. GoreeCloud DNS is a development version and runs nowhere yet. These files are tested on a throwaway computer in CI. Before it answers for a whole home, the DNS service that is there now needs a tested way back.

## Install

```sh
# Unbound, which checks DNSSEC. Needs a C compiler, libssl-dev and libexpat1-dev.
sudo packaging/unbound/build.sh /opt/gcdns

# The resolver, with the Codi compiler
codi build src/dns/server.codi -o gcdns
sudo packaging/systemd/install.sh ./gcdns

# Look at the settings, then start both
sudo systemctl enable --now gcdns-unbound gcdns
dig @127.0.0.1 -p 5300 example.com +dnssec
```

Installing starts nothing, and changes no DNS settings of the computer. At first, only the computer itself may ask, on port 5300. Who else may ask is up to `/etc/gcdns/gcdns.json`, see [forwarding](forwarding.md).

| Place | What is there |
| --- | --- |
| `/opt/gcdns` | The programs |
| `/etc/gcdns/gcdns.json` | Settings of the resolver. Only the administrator can read them |
| `/etc/gcdns/unbound.conf` | Settings of Unbound |
| `/var/lib/gcdns-unbound` | The key of the root, which Unbound renews by itself |

## Update and way back

- **Update:** build again and run `install.sh` again, then `systemctl restart gcdns`. Settings stay as they are.
- **Back to the version before:** `sudo mv /opt/gcdns/bin/gcdns.before /opt/gcdns/bin/gcdns`, then restart.
- **Remove:** `sudo packaging/systemd/install.sh --remove`. Settings and the root key stay.

Unbound does not update itself. Whoever runs it has to follow its [advisories](https://nlnetlabs.nl/projects/unbound/security-advisories/).

## What the services may do

Both run as users that exist only while they run. They see no home folders, can't write to the system, can't get new rights, and are limited in memory. `gcdns` may open port 53 and nothing more, and sees none of the settings of the computer except its own. Unbound has no rights at all, and one folder of its own. Both come back when they crash.

If Unbound does not run, `gcdns` gives only what was checked before. It never falls back to unchecked answers.

## How it is tested

`tests/service/installed.py` installs both, asks through them over UDP, TCP and IPv6, looks at the rights of the running programs, kills each of them, takes Unbound away, gives wrong settings, opens port 53, updates and removes everything. It needs a computer that is thrown away afterwards.
