# PostGIS on Debian (not Alpine) so that PGDG extension packages install.
# 16-3.7 is the maintained PostgreSQL 16 tag (Debian trixie). The older
# 16-3.4 tag runs on bullseye, whose PGDG apt repository no longer exists,
# so extensions can no longer be installed on it.
# h3-pg provides the h3 and h3_postgis extensions used by migration 0004.
FROM postgis/postgis:16-3.7

RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-16-h3 \
    && rm -rf /var/lib/apt/lists/*
