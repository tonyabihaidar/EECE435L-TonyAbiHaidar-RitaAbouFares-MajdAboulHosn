FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 BIND_HOST=0.0.0.0
WORKDIR /srv/security
COPY requirements-runtime-lock.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home security
COPY app ./app
COPY run_service.py ./
RUN mkdir -p instance && chown -R security:security instance
USER security
EXPOSE 5003
CMD ["python", "run_service.py", "reports"]
