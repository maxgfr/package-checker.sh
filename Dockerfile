# Dockerfile - Full version with built-in vulnerability data feeds
# Ships pre-downloaded GHSA and OSV feeds. The set of ecosystems baked in is
# selectable at build time via FEED_ECOSYSTEMS:
#   FEED_ECOSYSTEMS=all   (default) -> every ecosystem's ghsa-*/osv-* feeds, so
#                                      polyglot repos scan fully offline
#   FEED_ECOSYSTEMS=npm             -> only ghsa.purl + osv.purl (slimmer image)
#   FEED_ECOSYSTEMS=npm,pypi,golang -> comma list of purl types (npm keeps the
#                                      legacy filenames; others use *-<eco>.purl)
# The small runtime feed (osv-runtime.purl: Node.js / PHP CVEs) is always baked in.
# In a subset build, any ecosystem not baked in is auto-fetched at runtime from
# raw GitHub (detect-then-load), or you can restrict scanning with --ecosystems.

FROM --platform=$BUILDPLATFORM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS builder

ARG TARGETPLATFORM
ARG BUILDPLATFORM
ARG FEED_ECOSYSTEMS="all"

# Prune the full data/ feed set down to the selected ecosystems in the builder
# stage so only the chosen feeds land in the final image.
WORKDIR /build
COPY data/ /build/data/
# A missing feed fails the build: a typo in FEED_ECOSYSTEMS or an empty
# data/ must not ship a "full" image without feeds.
RUN set -eu; \
    mkdir -p /build/selected; \
    if [ "$FEED_ECOSYSTEMS" = "all" ]; then \
        cp /build/data/*.purl /build/selected/; \
    else \
        for eco in $(printf '%s' "$FEED_ECOSYSTEMS" | tr ',' ' '); do \
            if [ "$eco" = "npm" ]; then \
                cp /build/data/ghsa.purl /build/data/osv.purl /build/selected/; \
            else \
                cp "/build/data/ghsa-$eco.purl" "/build/data/osv-$eco.purl" /build/selected/; \
            fi; \
        done; \
        cp /build/data/osv-runtime.purl /build/selected/; \
    fi; \
    test -s /build/selected/osv-runtime.purl; \
    echo "FEED_ECOSYSTEMS=$FEED_ECOSYSTEMS -> selected feeds:"; \
    ls -1 /build/selected/

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

ARG VERSION=dev
ARG FEED_ECOSYSTEMS="all"

# Install only runtime dependencies
RUN apk upgrade --no-cache && apk add --no-cache bash curl gawk

# Create app directory
WORKDIR /app

# Copy the main script and the AI guides served by --help-ai (offline)
COPY script.sh /app/script.sh
COPY prompt.md /app/prompt.md
COPY docs/ai-guide.md /app/docs/ai-guide.md
COPY LICENSE THIRD_PARTY_NOTICES.md /app/
# Record exact third-party package versions, licenses and source commits.
RUN awk -F: 'BEGIN { OFS="\t"; print "package", "version", "license", "origin", "aports_commit" } \
    /^P:/ { p=substr($0,3) } /^V:/ { v=substr($0,3) } /^L:/ { l=substr($0,3) } \
    /^o:/ { o=substr($0,3) } /^c:/ { c=substr($0,3) } \
    /^$/ { if (p!="") print p,v,l,o,c; p=v=l=o=c="" } \
    END { if (p!="") print p,v,l,o,c }' /lib/apk/db/installed > /app/third-party-packages.tsv

# Copy the pruned vulnerability data feeds from the builder stage
COPY --from=builder /build/selected/ /app/data/

# Make script executable
RUN chmod +x /app/script.sh

# Create symlink for easier access
RUN ln -s /app/script.sh /usr/local/bin/package-checker

# The baked-in feeds are those of the image build (the dev image is rebuilt
# after each feed update): use them whatever their age instead of
# downloading them again in every container. Pass
# -e PACKAGE_CHECKER_MAX_FEED_AGE=2 (or --max-feed-age 2) to refresh older
# feeds when online (see docs/docker.md).
ENV PACKAGE_CHECKER_MAX_FEED_AGE=0

# Create workspace directory for user data
WORKDIR /workspace

# Set default command
ENTRYPOINT ["/app/script.sh"]
CMD ["--help"]

# Metadata
LABEL maintainer="package-checker.sh"
LABEL description="Vulnerability checker with built-in package vulnerability feeds (feeds selectable via the FEED_ECOSYSTEMS build-arg; default all)"
LABEL version="${VERSION}"
LABEL org.opencontainers.image.source="https://github.com/maxgfr/package-checker.sh"
LABEL org.opencontainers.image.description="Full version with built-in GHSA/OSV package vulnerability feeds (FEED_ECOSYSTEMS build-arg selects ecosystems; default all)"
# MIT applies to the application, not all third-party image components.
LABEL org.opencontainers.image.licenses="MIT"
LABEL com.package-checker.license-scope="application-only; see /app/THIRD_PARTY_NOTICES.md"
LABEL org.opencontainers.image.feed-ecosystems="${FEED_ECOSYSTEMS}"
