FROM python:3.13-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001 /data
COPY *.py .
USER 10001
ENTRYPOINT ["python", "-m", "uvicorn"]
CMD ["api:app", "--host", "0.0.0.0", "--no-access-log"]
