FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# System deps
RUN apt-get update && apt-get install -y \
    python3.11 python3-pip nodejs npm curl git \
    libssl-dev pkg-config build-essential \
    && rm -rf /var/lib/apt/lists/*

# Slither
RUN pip3 install slither-analyzer

# Foundry
RUN curl -L https://foundry.paradigm.xyz | bash
RUN /root/.foundry/bin/foundryup
ENV PATH="/root/.foundry/bin:$PATH"

# Echidna (precompiled binary)
RUN curl -L https://github.com/crytic/echidna/releases/latest/download/echidna-linux.tar.gz \
    | tar -xz -C /usr/local/bin/

# SmartAudit
WORKDIR /app
COPY . .
RUN pip3 install -e .

ENTRYPOINT ["smartaudit"]
