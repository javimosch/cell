# spike image: orchestrator + cell inside one container, as remotefs would run.
# NOT production packaging — the spike is the shape, not the image.
FROM debian:stable-slim
RUN apt-get update -qq && apt-get install -qq -y curl ca-certificates >/dev/null 2>&1 && rm -rf /var/lib/apt/lists/*
COPY cell-static /cell
COPY orchestrator.sh /orchestrator.sh
COPY jobs /jobs
RUN chmod +x /cell /orchestrator.sh
ENTRYPOINT ["/orchestrator.sh", "/jobs", "/state"]
