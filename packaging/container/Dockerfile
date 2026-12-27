# SPDX-License-Identifier: Apache-2.0
# GoreeCloud DNS and Unbound in one image, built from source. Build it from the top of the repository:
#   docker build -f packaging/container/Dockerfile --target service -t goreecloud-dns:<revision> .
FROM rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS resolver
# The same revision of Codi as in .github/workflows/codi.yml
ARG CODI=2e633928a1ebba920cb3b58d285c62a39c53f784
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends git ca-certificates gcc libc6-dev
RUN git init -q /codi && cd /codi && git fetch -q --depth 1 https://github.com/GoreeCloud/codi "$CODI" && git checkout -q FETCH_HEAD && cargo build --release --locked
COPY src /work/src
RUN cd /work && /codi/target/release/codi build src/dns/server.codi -o /gcdns && /codi/target/release/codi build src/dns/lists.codi -o /gcdns-lists

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS validator
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev make curl ca-certificates libssl-dev libexpat1-dev
COPY packaging/unbound/build.sh /build.sh
RUN JOBS=4 sh /build.sh /opt/gcdns

# Every file gets its rights here, because those of the copy of the repository depend on the computer.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS service
RUN apt-get update -qq && apt-get upgrade -y -qq && apt-get install -y -qq --no-install-recommends libssl3t64 libexpat1 ca-certificates && rm -rf /var/lib/apt/lists/* \
  && install -d -m 755 /etc/gcdns /opt/gcdns /opt/gcdns/bin /opt/gcdns/sbin \
  && install -d -o 65532 -g 65532 -m 700 /var/lib/gcdns-unbound
COPY --chmod=755 --from=validator /opt/gcdns/sbin/unbound /opt/gcdns/sbin/unbound-anchor /opt/gcdns/sbin/unbound-checkconf /opt/gcdns/sbin/
COPY --chmod=644 --from=validator /opt/gcdns/LICENSE.unbound /opt/gcdns/
COPY --chmod=755 --from=resolver /gcdns /gcdns-lists /opt/gcdns/bin/
COPY --chmod=644 LICENSE THIRD_PARTY_NOTICES.md /opt/gcdns/
COPY --chmod=644 packaging/unbound/unbound.conf packaging/container/gcdns.json /etc/gcdns/
COPY --chmod=755 packaging/container/validator.sh /opt/gcdns/bin/validator.sh
USER 65531:65531
CMD ["/opt/gcdns/bin/gcdns", "serve", "/etc/gcdns/gcdns.json"]

# Only for a trial: asks for well-known names for some days and counts.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS asker
RUN apt-get update -qq && apt-get upgrade -y -qq && apt-get install -y -qq --no-install-recommends python3-dnspython && rm -rf /var/lib/apt/lists/* \
  && install -d -m 755 /asker /asker/tests /asker/tests/service
COPY --chmod=644 tests/service/trial.py tests/service/watch.py /asker/tests/service/
USER 65533:65533
CMD ["python3", "-B", "/asker/tests/service/watch.py"]
