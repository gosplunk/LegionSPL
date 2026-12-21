ARG SOURCE_IMAGE
FROM ${SOURCE_IMAGE} AS release
COPY prepare.py /tmp/prepare-customer.py
RUN python /tmp/prepare-customer.py

# A new root filesystem keeps discarded private development layers out of docker save.
FROM scratch
COPY --from=release /usr /usr
COPY --from=release /customer-root /
COPY LICENSE /app/LICENSE
COPY START_HERE.md /app/docs/runbooks/initial_setup.md
ARG LEGION_REVISION
LABEL org.opencontainers.image.revision="${LEGION_REVISION}" io.legionspl.edition="investigation"
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONPATH=/app:/app/scripts PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    LANG=C.UTF-8 AGTSMITH_IMAGE_SOURCE_REVISION="${LEGION_REVISION}" AGTSMITH_IMAGE_BUILD_ID="${LEGION_REVISION}"
WORKDIR /app
EXPOSE 8787
CMD ["python", "scripts/web_ui_server.py", "--host", "0.0.0.0", "--port", "8787"]
