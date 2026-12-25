FROM python:3.12-slim
RUN useradd --system --no-create-home reader
WORKDIR /srv
COPY board ./board
USER reader
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-m", "board.healthcheck"]
CMD ["python", "-m", "board.server"]
