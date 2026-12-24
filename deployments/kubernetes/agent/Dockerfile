FROM debian:trixie-slim
# Only the client utilities run here. The NSD server stays on the host.
RUN apt-get update && apt-get install -y --no-install-recommends nsd ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && printf 'remote-control:\n  control-enable: yes\n  control-interface: /run/nsd/nsd.ctl\n' > /etc/nsd/nsd.conf
COPY --chmod=0555 arca-dns-agent /usr/local/bin/arca-dns-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/arca-dns-agent"]
CMD ["daemon", "--config", "/etc/arca-dns/agent.yaml"]
