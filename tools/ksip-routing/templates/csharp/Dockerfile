# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS virt
ENV FORGE_HOME=/opt/forge PATH="/opt/forge/bin:${PATH}" RUSTC_WRAPPER="" CARGO_BUILD_JOBS=2
COPY install-forge.sh /tmp/install-forge.sh
RUN sh /tmp/install-forge.sh
RUN git clone https://github.com/bytecodealliance/wasi-virt.git /src && cd /src \
    && git checkout ee89fc81d89cf30665c495a3a887ca6ed65b763b \
    && forge build --locked --release --no-default-features -p wasi-virt \
    && cp target/release/wasi-virt /wasi-virt

FROM mcr.microsoft.com/dotnet/sdk:10.0.100@sha256:c7445f141c04f1a6b454181bd098dcfa606c61ba0bd213d0a702489e5bd4cd71 AS build
RUN curl --fail --silent --show-error --location --retry 3 https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-29/wasi-sdk-29.0-x86_64-linux.tar.gz -o /tmp/wasi-sdk.tar.gz \
    && echo "87d1d1a2879d139cdc624b968efad3d4a97b8078cdff95e63ac88ecafd1a0171  /tmp/wasi-sdk.tar.gz" | sha256sum -c - \
    && mkdir -p /root/.wasi-sdk && tar -xzf /tmp/wasi-sdk.tar.gz -C /root/.wasi-sdk \
    && mv /root/.wasi-sdk/wasi-sdk-29.0-x86_64-linux /root/.wasi-sdk/wasi-sdk-29.0 && rm /tmp/wasi-sdk.tar.gz
WORKDIR /src
COPY . .
RUN dotnet restore Policy/Policy.csproj --locked-mode \
    && dotnet run --project Tests/Tests.csproj --configuration Release \
    && dotnet build Policy/Policy.csproj --no-restore --configuration Release
COPY --from=virt /wasi-virt /usr/local/bin/wasi-virt
RUN wasi-virt Policy/bin/Release/net10.0/wasi-wasm/native/Policy.wasm --allow-clocks -o /policy.wasm

FROM scratch AS output
COPY --from=build /policy.wasm /policy.wasm
