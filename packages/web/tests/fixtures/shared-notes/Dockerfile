FROM python:3.12-slim
WORKDIR /srv
COPY app.py .
USER 65534
EXPOSE 8000
CMD ["python", "app.py", "0.0.0.0", "8000"]
