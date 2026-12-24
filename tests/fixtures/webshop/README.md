# Webshop

A small shop for tea and coffee: product pages, a JSON API and a staff area.

## Features

- Search the catalogue by product name
- Place an order through the JSON API
- Staff can sign in and see orders

## Run

    docker build -t webshop .
    docker run -p 8000:8000 webshop

Tests: `python -m unittest discover -s tests -t .`

The API is described in `openapi.yaml`. The nightly import in `jobs/` runs on another machine and has its own
requirements file.
