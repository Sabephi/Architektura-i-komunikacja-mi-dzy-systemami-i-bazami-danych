from datetime import datetime, timedelta
import hashlib
import requests
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
import jwt
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, Float, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, Session
import os
from fastapi.responses import HTMLResponse

DATABASE_URL = "sqlite:///./expenses.db"
Base = declarative_base()
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

SECRET_KEY = "secret_key_2026"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/token")

class UserDB(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    initial_balance = Column(Float, default=0.0)

class TransactionDB(Base):
    __tablename__ = "transactions"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    title = Column(String)
    amount = Column(Float)
    currency = Column(String)
    type = Column(String)
    date = Column(String)

Base.metadata.create_all(bind=engine)

class UserCreate(BaseModel):
    username: str
    password: str

class BalanceUpdate(BaseModel):
    initial_balance: float

class TransactionCreate(BaseModel):
    title: str
    amount: float
    currency: str
    type: str
    date: str

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(password: str, hashed: str) -> bool:
    return hash_password(password) == hashed

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Brak autoryzacji")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Brak autoryzacji")
    user = db.query(UserDB).filter(UserDB.username == username).first()
    if user is None:
        raise HTTPException(status_code=401, detail="Użytkownik nie istnieje")
    return user

app = FastAPI(title="Dziennik Finansowy API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/auth/register")
def register(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(UserDB).filter(UserDB.username == user.username).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Użytkownik już istnieje")
    new_user = UserDB(username=user.username, password_hash=hash_password(user.password))
    db.add(new_user)
    db.commit()
    return {"message": "Zarejestrowano pomyślnie"}

@app.post("/auth/token")
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(UserDB).filter(UserDB.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.password_hash):
        raise HTTPException(status_code=400, detail="Błędny login lub hasło")
    access_token = create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/api/user/profile")
def get_profile(current_user: UserDB = Depends(get_current_user)):
    return {"username": current_user.username, "initial_balance": current_user.initial_balance}

@app.put("/api/user/balance")
def update_balance(data: BalanceUpdate, current_user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    user = db.query(UserDB).filter(UserDB.id == current_user.id).first()
    user.initial_balance = data.initial_balance
    db.commit()
    return {"message": "Zaktualizowano stan konta", "initial_balance": user.initial_balance}

@app.get("/api/rates/{base}")
def get_rates(base: str):
    try:
        res = requests.get(f"https://api.exchangerate-api.com/v4/latest/{base.upper()}")
        res.raise_for_status()
        return res.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Błąd pobierania kursów walut")

@app.get("/api/transactions")
def get_transactions(current_user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(TransactionDB).filter(TransactionDB.user_id == current_user.id).order_by(TransactionDB.date.desc()).all()

@app.post("/api/transactions")
def create_transaction(tx: TransactionCreate, current_user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    new_tx = TransactionDB(
        user_id=current_user.id,
        title=tx.title,
        amount=tx.amount,
        currency=tx.currency,
        type=tx.type,
        date=tx.date
    )
    db.add(new_tx)
    db.commit()
    db.refresh(new_tx)
    return new_tx

@app.delete("/api/transactions/{tx_id}")
def delete_transaction(tx_id: int, current_user: UserDB = Depends(get_current_user), db: Session = Depends(get_db)):
    item = db.query(TransactionDB).filter(TransactionDB.id == tx_id, TransactionDB.user_id == current_user.id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Nie znaleziono transakcji")
    db.delete(item)
    db.commit()
    return {"message": "Usunięto pomyślnie"}

@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    path = os.path.join(os.path.dirname(__file__), "..", "Frontend", "index.html")
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)