FROM python:3.11-slim

LABEL maintainer="Sebastian Alderson and Evelyn <aldersonosintgrp@proton.me>"
LABEL org.opencontainers.image.title="PriceHawk"
LABEL org.opencontainers.image.description="Universal price manipulation vulnerability scanner"
LABEL org.opencontainers.image.source="https://github.com/Aldersonosintgroup/PriceHawk"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /pricehawk

# Install dependencies first (layer cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source
COPY core/ ./core/
COPY price_hawk.py .

# Reports output directory
RUN mkdir -p /reports

ENTRYPOINT ["python", "price_hawk.py"]
CMD ["--help"]
