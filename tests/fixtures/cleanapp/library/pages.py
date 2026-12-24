from html import escape

LAYOUT = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{title} - Reading list</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/static/style.css"><link rel="icon" href="data:,"></head>
<body><nav aria-label="Main"><a href="/">Home</a> <a href="/books">Books</a></nav>
<main><h1>{title}</h1>{content}</main></body>
</html>"""


def page(title, content):
    """`content` is HTML that the caller has already escaped."""
    return LAYOUT.format(title=escape(title), content=content)


def home():
    return page("Reading list", '<p>Books we would like to read together.</p><p><a href="/books">See all books</a></p>')


def books(found, text):
    items = "".join(f"<li>{escape(book['title'])}, {book['pages']} pages</li>" for book in found)
    return page("Books", f"""<form action="/books" method="get"><label for="q">Title contains</label>
<input id="q" name="q" type="search" maxlength="100" value="{escape(text)}"><button type="submit">Search</button></form>
<ul>{items or "<li>No book matches.</li>"}</ul>""")


def missing():
    return page("Page not found", '<p><a href="/">Back to the start</a></p>')
