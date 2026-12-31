FROM golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
RUN apt-get update && apt-get install -y --no-install-recommends php-cli python3 rpm dpkg-dev clang libbpf-dev libelf-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
