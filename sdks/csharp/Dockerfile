FROM mcr.microsoft.com/dotnet/sdk:10.0.100@sha256:c7445f141c04f1a6b454181bd098dcfa606c61ba0bd213d0a702489e5bd4cd71
RUN curl --fail --silent --show-error --location --retry 3 \
      https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-29/wasi-sdk-29.0-x86_64-linux.tar.gz \
      -o /tmp/wasi-sdk.tar.gz \
    && echo "87d1d1a2879d139cdc624b968efad3d4a97b8078cdff95e63ac88ecafd1a0171  /tmp/wasi-sdk.tar.gz" | sha256sum -c - \
    && mkdir -p /root/.wasi-sdk \
    && tar -xzf /tmp/wasi-sdk.tar.gz -C /root/.wasi-sdk \
    && rm /tmp/wasi-sdk.tar.gz
RUN mv /root/.wasi-sdk/wasi-sdk-29.0-x86_64-linux /root/.wasi-sdk/wasi-sdk-29.0
WORKDIR /workspace
