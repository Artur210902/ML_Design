FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
WORKDIR /app
COPY src /app/src
COPY scripts /app/scripts
COPY data/hw3/experiment.json /app/data/hw3/experiment.json
USER 65534:65534
EXPOSE 8000
CMD ["python", "-m", "src.inference", "--host", "0.0.0.0", "--port", "8000"]
