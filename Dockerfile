FROM mcr.microsoft.com/playwright:v1.49.0-noble

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl bash \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Playwright スクリプト
COPY playwright/package.json ./playwright/
RUN cd playwright && npm install && npx playwright install chromium

COPY playwright/ ./playwright/

# curl ベースの攻撃スクリプト
COPY attacks/ ./attacks/
RUN chmod +x ./attacks/*.sh

COPY run-loop.sh ./
RUN chmod +x ./run-loop.sh

ENV ATTACKER_CREDS=hanako.tanaka@email.demo.nrkk.technology:qwerty
ENV INTERVAL_MINUTES=60
ENV DELAY=1

CMD ["./run-loop.sh"]
