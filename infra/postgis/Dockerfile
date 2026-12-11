# PostGIS on Debian (not Alpine) so that PGDG extension packages install.
# h3-pg provides the h3 and h3_postgis extensions used by migration 0004.
FROM postgis/postgis:16-3.4

RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-16-h3 \
    && rm -rf /var/lib/apt/lists/*
