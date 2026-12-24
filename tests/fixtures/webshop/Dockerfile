FROM python:3.12-slim
WORKDIR /srv
COPY shop ./shop
COPY static ./static
EXPOSE 8000
CMD ["python", "-m", "shop.server"]
