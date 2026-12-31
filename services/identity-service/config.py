import os

SECRET_KEY = os.getenv("SECRET_KEY", "sentinelai-secret-key-super-secure-2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24 # 24 hours for dev

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///../../database/sentinelai.db")
