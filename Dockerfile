FROM node:22-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-pip ca-certificates \
    && pip3 install --no-cache-dir --break-system-packages cryptography sympy \
    && ln -sf /usr/bin/python3 /usr/bin/python \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Resolve Linux-native optional bindings cleanly inside the container (fixes npm/cli#4828
# when host package-lock.json was generated on Windows for @nomicfoundation/edr).
COPY package.json ./
RUN npm install --no-audit --no-fund \
    && node -e "require('@nomicfoundation/edr')"

COPY . .
RUN npx hardhat compile

EXPOSE 4000 8545
CMD ["node", "server/app_server.js"]
