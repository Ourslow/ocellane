FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY yara_scan.py .

# Les règles viennent du dépôt (yara/rules, monté en lecture seule sur /rules) :
# règles maison, règles tierces de `make yara-update`, règles locales.
CMD ["python", "yara_scan.py"]
