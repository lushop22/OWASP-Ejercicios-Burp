FROM python:3.12-slim

WORKDIR /app

# Instalar dependencias primero (capa cacheada)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar código de la aplicación y frontend estático
COPY . .

# Crear directorio para la base de datos
RUN mkdir -p /data

EXPOSE 5000

CMD ["python3", "app.py"]
