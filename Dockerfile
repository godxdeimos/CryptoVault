
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .

RUN python -m pip install --no-cache-dir \
    -r requirements.txt

RUN groupadd --system vault && \
    useradd --system --gid vault vault

COPY . .

RUN mkdir -p \
    /app/instance \
    /app/uploads \
    /app/encrypted_files \
    /app/decrypted_files && \
    chown -R vault:vault /app/instance \
    /app/uploads \
    /app/encrypted_files \
    /app/decrypted_files

USER vault

EXPOSE 5000

CMD ["waitress-serve", \
     "--listen=0.0.0.0:5000", \
     "--ident=CryptoVault", \
     "--threads=4", \
     "--max-request-body-size=17825792", \
     "app:app"]
