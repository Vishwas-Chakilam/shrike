FROM python:3.12-slim
RUN useradd --system --no-create-home reader
WORKDIR /srv
COPY library ./library
COPY static ./static
USER reader
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-m", "library.healthcheck"]
CMD ["python", "-m", "library.server"]
