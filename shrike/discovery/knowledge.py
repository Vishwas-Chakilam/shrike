"""What well-known packages and images mean. Keys are lower-case package or import names."""

from __future__ import annotations

import re

LANGUAGES = {
    ".py": "Python", ".pyw": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".jsx": "JavaScript", ".ts": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript", ".tsx": "TypeScript",
    ".vue": "Vue", ".svelte": "Svelte", ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala",
    ".go": "Go", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".fs": "F#", ".c": "C", ".h": "C",
    ".cc": "C++", ".cpp": "C++", ".hpp": "C++", ".swift": "Swift", ".dart": "Dart", ".ex": "Elixir",
    ".exs": "Elixir", ".lua": "Lua", ".pl": "Perl", ".r": "R", ".sh": "Shell", ".bash": "Shell",
    ".ps1": "PowerShell", ".sql": "SQL", ".html": "HTML", ".htm": "HTML", ".css": "CSS", ".scss": "CSS",
    ".tf": "Terraform", ".graphql": "GraphQL", ".gql": "GraphQL",
}

# package -> (framework, application types it implies)
FRAMEWORKS: dict[str, tuple[str, tuple[str, ...]]] = {
    "flask": ("Flask", ()), "quart": ("Quart", ()), "bottle": ("Bottle", ()), "pyramid": ("Pyramid", ("web",)),
    "django": ("Django", ("web",)), "djangorestframework": ("Django REST Framework", ("api",)),
    "rest_framework": ("Django REST Framework", ("api",)), "fastapi": ("FastAPI", ("api",)),
    "starlette": ("Starlette", ("api",)), "litestar": ("Litestar", ("api",)), "sanic": ("Sanic", ("api",)),
    "falcon": ("Falcon", ("api",)), "aiohttp.web": ("aiohttp", ("api",)), "tornado": ("Tornado", ("web",)),
    "streamlit": ("Streamlit", ("web",)), "gradio": ("Gradio", ("web",)), "dash": ("Dash", ("web",)),
    "express": ("Express", ()), "fastify": ("Fastify", ("api",)), "koa": ("Koa", ("api",)),
    "@hapi/hapi": ("hapi", ("api",)), "hono": ("Hono", ("api",)), "@nestjs/core": ("NestJS", ("api",)),
    "next": ("Next.js", ("web",)), "nuxt": ("Nuxt", ("web",)), "react-dom": ("React", ("web",)),
    "react": ("React", ()), "vue": ("Vue", ("web",)), "@angular/core": ("Angular", ("web",)),
    "svelte": ("Svelte", ("web",)), "@remix-run/react": ("Remix", ("web",)), "astro": ("Astro", ("web",)),
    "electron": ("Electron", ("desktop",)), "@tauri-apps/api": ("Tauri", ("desktop",)),
    "tauri": ("Tauri", ("desktop",)), "nw": ("NW.js", ("desktop",)),
    "pyqt5": ("PyQt", ("desktop",)), "pyqt6": ("PyQt", ("desktop",)), "pyside2": ("PySide", ("desktop",)),
    "pyside6": ("PySide", ("desktop",)), "tkinter": ("Tkinter", ("desktop",)), "wx": ("wxPython", ("desktop",)),
    "wxpython": ("wxPython", ("desktop",)), "kivy": ("Kivy", ("desktop",)), "customtkinter": ("Tkinter", ("desktop",)),
    "org.springframework.boot:spring-boot-starter-web": ("Spring Boot", ("api",)),
    "org.springframework.boot:spring-boot-starter-webflux": ("Spring Boot", ("api",)),
    "org.springframework.boot:spring-boot-starter-thymeleaf": ("Thymeleaf", ("web",)),
    "org.springframework.boot:spring-boot-starter": ("Spring Boot", ()),
    "org.openjfx:javafx-controls": ("JavaFX", ("desktop",)), "io.quarkus:quarkus-rest": ("Quarkus", ("api",)),
    "github.com/gin-gonic/gin": ("Gin", ("api",)), "github.com/labstack/echo/v4": ("Echo", ("api",)),
    "github.com/gofiber/fiber/v2": ("Fiber", ("api",)), "github.com/go-chi/chi/v5": ("chi", ("api",)),
    "github.com/gorilla/mux": ("gorilla/mux", ("api",)), "google.golang.org/grpc": ("gRPC", ("service",)),
    "actix-web": ("Actix Web", ("api",)), "axum": ("Axum", ("api",)), "rocket": ("Rocket", ("api",)),
    "warp": ("warp", ("api",)), "rails": ("Ruby on Rails", ("web",)), "sinatra": ("Sinatra", ("web",)),
    "laravel/framework": ("Laravel", ("web",)), "symfony/framework-bundle": ("Symfony", ("web",)),
    "slim/slim": ("Slim", ("api",)), "celery": ("Celery", ("service",)), "rq": ("RQ", ("service",)),
    "dramatiq": ("Dramatiq", ("service",)), "grpcio": ("gRPC", ("service",)), "grpc": ("gRPC", ("service",)),
    "@grpc/grpc-js": ("gRPC", ("service",)), "bullmq": ("BullMQ", ("service",)),
    "strawberry": ("Strawberry", ("graphql",)), "strawberry-graphql": ("Strawberry", ("graphql",)),
    "graphene": ("Graphene", ("graphql",)), "ariadne": ("Ariadne", ("graphql",)),
    "graphql": ("GraphQL.js", ("graphql",)), "apollo-server": ("Apollo Server", ("graphql",)),
    "@apollo/server": ("Apollo Server", ("graphql",)), "graphql-yoga": ("GraphQL Yoga", ("graphql",)),
    "@nestjs/graphql": ("NestJS GraphQL", ("graphql",)), "github.com/99designs/gqlgen": ("gqlgen", ("graphql",)),
    "click": ("Click", ("cli",)), "typer": ("Typer", ("cli",)), "docopt": ("docopt", ("cli",)),
    "fire": ("Fire", ("cli",)), "commander": ("Commander", ("cli",)), "yargs": ("yargs", ("cli",)),
    "github.com/spf13/cobra": ("Cobra", ("cli",)), "github.com/urfave/cli/v2": ("urfave/cli", ("cli",)),
    "clap": ("clap", ("cli",)), "info.picocli:picocli": ("picocli", ("cli",)), "thor": ("Thor", ("cli",)),
    "symfony/console": ("Symfony Console", ("cli",)),
    "langchain": ("LangChain", ("ai_agent",)), "langchain-core": ("LangChain", ("ai_agent",)),
    "langchain_core": ("LangChain", ("ai_agent",)), "langgraph": ("LangGraph", ("ai_agent",)),
    "@langchain/core": ("LangChain", ("ai_agent",)), "llama-index": ("LlamaIndex", ("ai_agent",)),
    "llama_index": ("LlamaIndex", ("ai_agent",)), "crewai": ("CrewAI", ("ai_agent",)),
    "autogen": ("AutoGen", ("ai_agent",)), "pyautogen": ("AutoGen", ("ai_agent",)),
    "semantic-kernel": ("Semantic Kernel", ("ai_agent",)), "semantic_kernel": ("Semantic Kernel", ("ai_agent",)),
    "pydantic-ai": ("Pydantic AI", ("ai_agent",)), "pydantic_ai": ("Pydantic AI", ("ai_agent",)),
    "openai": ("OpenAI SDK", ("ai_agent",)), "openai-agents": ("OpenAI Agents SDK", ("ai_agent",)),
    "anthropic": ("Anthropic SDK", ("ai_agent",)), "@anthropic-ai/sdk": ("Anthropic SDK", ("ai_agent",)),
    "mcp": ("Model Context Protocol", ("ai_agent",)), "fastmcp": ("Model Context Protocol", ("ai_agent",)),
    "@modelcontextprotocol/sdk": ("Model Context Protocol", ("ai_agent",)), "ai": ("Vercel AI SDK", ("ai_agent",)),
    "litellm": ("LiteLLM", ("ai_agent",)), "ollama": ("Ollama", ("ai_agent",)),
    "transformers": ("Transformers", ()),
}
# Frameworks whose routes Shrike cannot extract; their endpoints would be missing without any sign of it.
UNSUPPORTED_ROUTES = {"Bottle", "Pyramid", "Litestar", "Sanic", "Falcon", "aiohttp", "Tornado", "Quarkus", "hapi",
                      "Actix Web", "Axum", "Rocket", "warp", "Sinatra", "Symfony", "Slim",
                      "Nuxt", "Remix", "Streamlit", "Gradio", "Dash", "gRPC"}

DATA_STORES = {
    "psycopg": "PostgreSQL", "psycopg2": "PostgreSQL", "psycopg2-binary": "PostgreSQL", "asyncpg": "PostgreSQL",
    "pg": "PostgreSQL", "postgres": "PostgreSQL", "org.postgresql:postgresql": "PostgreSQL",
    "github.com/lib/pq": "PostgreSQL", "github.com/jackc/pgx/v5": "PostgreSQL", "gorm.io/driver/postgres": "PostgreSQL",
    "pymysql": "MySQL", "mysqlclient": "MySQL", "mysqldb": "MySQL", "mysql": "MySQL", "mysql2": "MySQL",
    "com.mysql:mysql-connector-j": "MySQL", "mysql:mysql-connector-java": "MySQL",
    "github.com/go-sql-driver/mysql": "MySQL", "sqlite3": "SQLite", "aiosqlite": "SQLite", "better-sqlite3": "SQLite",
    "github.com/mattn/go-sqlite3": "SQLite", "com.h2database:h2": "H2", "pyodbc": "ODBC database",
    "mssql": "SQL Server", "oracledb": "Oracle Database", "pymongo": "MongoDB", "motor": "MongoDB",
    "mongoose": "MongoDB", "mongodb": "MongoDB", "go.mongodb.org/mongo-driver": "MongoDB", "redis": "Redis",
    "ioredis": "Redis", "github.com/redis/go-redis/v9": "Redis", "elasticsearch": "Elasticsearch",
    "@elastic/elasticsearch": "Elasticsearch", "opensearch-py": "OpenSearch", "cassandra-driver": "Cassandra",
    "neo4j": "Neo4j", "kafka-python": "Kafka", "confluent-kafka": "Kafka", "confluent_kafka": "Kafka",
    "kafkajs": "Kafka", "pika": "RabbitMQ", "amqplib": "RabbitMQ", "chromadb": "Chroma", "pinecone": "Pinecone",
    "qdrant-client": "Qdrant", "qdrant_client": "Qdrant", "weaviate": "Weaviate", "sqlalchemy": "SQL database (SQLAlchemy)",
    "sqlmodel": "SQL database (SQLModel)", "peewee": "SQL database (Peewee)", "sequelize": "SQL database (Sequelize)",
    "typeorm": "SQL database (TypeORM)", "knex": "SQL database (Knex)", "@prisma/client": "SQL database (Prisma)",
    "gorm.io/gorm": "SQL database (GORM)", "duckdb": "DuckDB", "dynamoose": "DynamoDB",
}
IMAGE_STORES = {
    "postgres": "PostgreSQL", "postgis": "PostgreSQL", "timescaledb": "PostgreSQL", "pgvector": "PostgreSQL",
    "mysql": "MySQL", "mariadb": "MariaDB", "redis": "Redis", "valkey": "Valkey", "memcached": "Memcached",
    "mongo": "MongoDB", "elasticsearch": "Elasticsearch", "opensearch": "OpenSearch", "rabbitmq": "RabbitMQ",
    "kafka": "Kafka", "cassandra": "Cassandra", "neo4j": "Neo4j", "minio": "MinIO", "qdrant": "Qdrant",
    "chroma": "Chroma", "clickhouse-server": "ClickHouse", "nats": "NATS", "influxdb": "InfluxDB",
}
URL_STORES = {
    "postgres": "PostgreSQL", "postgresql": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB", "sqlite": "SQLite",
    "mongodb": "MongoDB", "redis": "Redis", "rediss": "Redis", "amqp": "RabbitMQ", "amqps": "RabbitMQ",
    "mssql": "SQL Server", "oracle": "Oracle Database",
}
DB_ENGINES = {"postgresql": "PostgreSQL", "postgis": "PostgreSQL", "mysql": "MySQL", "sqlite3": "SQLite",
              "sqlite": "SQLite", "oracle": "Oracle Database", "mongodb": "MongoDB", "sqlserver": "SQL Server"}

INTEGRATIONS = {
    "stripe": "Stripe", "paypalrestsdk": "PayPal", "braintree": "Braintree", "razorpay": "Razorpay",
    "twilio": "Twilio", "sendgrid": "SendGrid", "@sendgrid/mail": "SendGrid", "mailgun-js": "Mailgun",
    "resend": "Resend", "nodemailer": "SMTP email", "smtplib": "SMTP email", "boto3": "AWS", "botocore": "AWS",
    "aioboto3": "AWS", "aws-sdk": "AWS", "@aws-sdk/client-s3": "AWS", "google-cloud-storage": "Google Cloud",
    "google.cloud": "Google Cloud", "@google-cloud/storage": "Google Cloud", "firebase-admin": "Firebase",
    "firebase_admin": "Firebase", "firebase": "Firebase", "azure-storage-blob": "Azure", "azure-identity": "Azure",
    "azure": "Azure", "openai": "OpenAI", "anthropic": "Anthropic", "@anthropic-ai/sdk": "Anthropic",
    "google-generativeai": "Google Gemini", "google.generativeai": "Google Gemini", "cohere": "Cohere",
    "mistralai": "Mistral", "sentry-sdk": "Sentry", "sentry_sdk": "Sentry", "@sentry/node": "Sentry",
    "slack-sdk": "Slack", "slack_sdk": "Slack", "@slack/web-api": "Slack", "discord": "Discord",
    "discord.py": "Discord", "discord.js": "Discord", "telegram": "Telegram", "python-telegram-bot": "Telegram",
    "pygithub": "GitHub", "github": "GitHub", "@octokit/rest": "GitHub", "hvac": "HashiCorp Vault",
    "algoliasearch": "Algolia", "supabase": "Supabase", "@supabase/supabase-js": "Supabase", "plaid": "Plaid",
    "com.stripe:stripe-java": "Stripe", "github.com/stripe/stripe-go": "Stripe", "shopify": "Shopify",
}

AUTH = {
    "flask_login": "Session login (Flask-Login)", "flask-login": "Session login (Flask-Login)",
    "flask_jwt_extended": "JWT (Flask-JWT-Extended)", "flask-jwt-extended": "JWT (Flask-JWT-Extended)",
    "flask_httpauth": "HTTP auth (Flask-HTTPAuth)", "flask-httpauth": "HTTP auth (Flask-HTTPAuth)",
    "flask-security": "Flask-Security", "flask-security-too": "Flask-Security", "jwt": "JWT (PyJWT)",
    "pyjwt": "JWT (PyJWT)", "jose": "JWT (python-jose)", "python-jose": "JWT (python-jose)",
    "authlib": "OAuth (Authlib)", "passlib": "Password hashing (passlib)", "bcrypt": "Password hashing (bcrypt)",
    "argon2": "Password hashing (argon2)", "argon2-cffi": "Password hashing (argon2)",
    "fastapi_users": "FastAPI Users", "fastapi-users": "FastAPI Users", "django.contrib.auth": "Django authentication",
    "django-allauth": "OAuth (django-allauth)", "allauth": "OAuth (django-allauth)",
    "djangorestframework-simplejwt": "JWT (SimpleJWT)", "rest_framework_simplejwt": "JWT (SimpleJWT)",
    "casbin": "Policy authorization (Casbin)", "passport": "Passport", "passport-jwt": "JWT (Passport)",
    "@nestjs/passport": "Passport", "@nestjs/jwt": "JWT (NestJS)", "jsonwebtoken": "JWT (jsonwebtoken)",
    "express-jwt": "JWT (express-jwt)", "express-session": "Sessions (express-session)",
    "cookie-session": "Sessions (cookie-session)", "next-auth": "NextAuth", "bcryptjs": "Password hashing (bcrypt)",
    "@auth0/nextjs-auth0": "Auth0", "@clerk/nextjs": "Clerk", "keycloak-connect": "Keycloak",
    "org.springframework.boot:spring-boot-starter-security": "Spring Security",
    "org.springframework.boot:spring-boot-starter-oauth2-resource-server": "OAuth2 (Spring Security)",
    "io.jsonwebtoken:jjwt-api": "JWT (JJWT)", "io.jsonwebtoken:jjwt": "JWT (JJWT)",
    "github.com/golang-jwt/jwt/v5": "JWT (golang-jwt)", "github.com/golang-jwt/jwt/v4": "JWT (golang-jwt)",
    "golang.org/x/crypto": "Password hashing (x/crypto)", "golang.org/x/oauth2": "OAuth (x/oauth2)",
    "devise": "Devise", "omniauth": "OAuth (OmniAuth)", "laravel/sanctum": "Laravel Sanctum",
    "laravel/passport": "Laravel Passport", "ldap3": "LDAP", "python-ldap": "LDAP", "msal": "Microsoft Entra ID",
    "jsonwebtoken-rs": "JWT", "oauthlib": "OAuth (oauthlib)",
}
TEST_RUNNERS = {
    "jest": "jest", "vitest": "vitest", "mocha": "mocha", "ava": "ava", "@playwright/test": "playwright",
    "cypress": "cypress", "jasmine": "jasmine", "@angular/cli": "",
}

# Names that show a guard is applied to a route. "session" is excluded: Depends(get_session) is a database session.
AUTH_NAME = re.compile(
    r"auth|login|log_in|signed_?in|current_?user|jwt|token|permission|role|api_?key|admin|protect|principal|"
    r"guard|passport|security", re.IGNORECASE)

SENSITIVE: dict[str, str] = {
    name: category for category, names in {
        "credentials": "password passwd pwd password_hash hashed_password secret secret_key client_secret api_key "
                       "apikey access_token refresh_token auth_token private_key otp mfa_secret pin security_answer "
                       "session_token reset_token",
        "financial": "credit_card card_number cc_number cvv cvc iban bank_account account_number routing_number "
                     "salary sort_code",
        "government id": "ssn social_security social_security_number passport passport_number national_id tax_id "
                         "driver_license drivers_license aadhaar pan_number",
        "personal": "email email_address phone phone_number mobile_number date_of_birth dob birth_date birthdate "
                    "home_address street_address postal_code first_name last_name full_name ip_address gender",
        "health": "diagnosis medical_record medical_history blood_type prescription health_condition",
    }.items() for name in names.split()
}


def snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name[:100]).replace("-", "_").lower()


def sensitive(name: str) -> str | None:
    return SENSITIVE.get(snake(name))
