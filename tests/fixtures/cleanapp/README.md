# Reading list

A small web application and JSON API for a shared reading list.

    docker build -t reading-list .
    docker run -p 8000:8000 reading-list

Tests: `python -m unittest discover -s tests -t .`
