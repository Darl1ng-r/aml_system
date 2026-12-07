# Hardened Minimal Envoy API Gateway Image (Section 11)
# Runs as explicit numeric non-root UID 101:101 with read-only config template
FROM envoyproxy/envoy:v1.40.2

LABEL org.opencontainers.image.title="AML Sentinel Envoy API Gateway" \
      org.opencontainers.image.vendor="AML Sentinel"

COPY --chown=root:root envoy.yaml /etc/envoy/envoy.yaml.tmpl
COPY --chown=root:root entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod 0444 /etc/envoy/envoy.yaml.tmpl \
    && chmod 0555 /usr/local/bin/entrypoint.sh

USER 101:101

EXPOSE 10000 9901

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["sh", "-c", "exec 3<>/dev/tcp/127.0.0.1/9901 && printf 'GET /ready HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3 && grep -q '200 OK' <&3"]

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
