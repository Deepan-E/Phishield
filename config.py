from pathlib import Path
from dotenv import dotenv_values


ENV_FILE = Path(__file__).resolve().parent / ".env"

env = dotenv_values(ENV_FILE, interpolate=False)

SECRET_KEY = env.get("SECRET_KEY")


DB_CONFIG = {
    "host": env.get("DB_HOST", "127.0.0.1"),
    "port": int(env.get("DB_PORT", "3306")),
    "user": env.get("DB_USER"),
    "password": env.get("DB_PASSWORD"),
    "database": env.get("DB_NAME", "phishield"),
    "charset": "utf8mb4",
    "connection_timeout": 5
}