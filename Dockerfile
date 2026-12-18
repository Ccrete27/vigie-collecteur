FROM python:3.13-slim

LABEL org.opencontainers.image.source="https://github.com/Ccrete27/vigie-collecteur" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Collecteur Vigie : inventaire cryptographique (CBOM CycloneDX) d'un dépôt, en lecture seule, sans réseau."

COPY pyproject.toml README.md LICENSE NOTICE /construction/
COPY vigie_collecteur /construction/vigie_collecteur
RUN pip install --no-cache-dir /construction && rm -rf /construction

USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["vigie-collecteur"]
