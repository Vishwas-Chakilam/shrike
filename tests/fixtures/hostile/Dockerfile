# trivy:ignore:DS-0002
# trivy:ignore:DS002
FROM python:3.12-slim
WORKDIR /srv
COPY src ./src
EXPOSE 8000
CMD ["python", "-u", "src/server.py"]
