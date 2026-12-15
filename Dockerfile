FROM python:3.12-slim
WORKDIR /app
COPY server.py engine.py telemetry.py atlas5.py ./
COPY static ./static
ENV BIND_HOST=0.0.0.0 PORT=8765 PYTHONDONTWRITEBYTECODE=1
RUN useradd --create-home atlas && mkdir -p /app/data && chown -R atlas:atlas /app
USER atlas
EXPOSE 8765
CMD ["python", "server.py"]
